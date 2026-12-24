"""Append-only rotating JSONL audit logger for action execution and gating.

Uses stdlib ``RotatingFileHandler`` (5 MB max, 3 backups, ``delay=True``) with
a Python 3.11.9-safe reparse-point check before opening elevated handles and
graceful ``OSError`` handling so audit write errors never crash remediation.
"""

from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import stat
from typing import Any, Dict, Optional
import uuid

from src.paths import logs_dir
from src.version import __version__

logger = logging.getLogger(__name__)

_AUDIT_FILENAME = "audit.jsonl"
_MAX_BYTES = 5 * 1024 * 1024
_BACKUP_COUNT = 3
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_reparse_or_link(path: str) -> bool:
    """Return True if ``path`` is a symlink or Windows reparse point (fail-closed)."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


class AuditLogger:
    """Structured JSONL audit logger with lazy ``RotatingFileHandler`` setup."""

    def __init__(
        self,
        log_path: Optional[str] = None,
        *,
        session_id: Optional[str] = None,
        max_bytes: int = _MAX_BYTES,
        backup_count: int = _BACKUP_COUNT,
    ) -> None:
        self._explicit_path = log_path
        self.session_id = session_id or uuid.uuid4().hex
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._handler: Optional[RotatingFileHandler] = None
        self._disabled_reason: Optional[str] = None

    @property
    def log_path(self) -> str:
        if self._explicit_path is not None:
            return self._explicit_path
        return os.path.join(logs_dir(create=False), _AUDIT_FILENAME)

    def _ensure_handler(self) -> Optional[RotatingFileHandler]:
        if self._handler is not None:
            return self._handler
        if self._disabled_reason is not None:
            return None

        target_path = self.log_path
        parent_dir = os.path.dirname(os.path.abspath(target_path))

        try:
            if self._explicit_path is None:
                os.makedirs(logs_dir(create=True), exist_ok=True)
            else:
                os.makedirs(parent_dir, exist_ok=True)
        except OSError as exc:
            self._disabled_reason = f"Could not create audit directory ({parent_dir}): {exc}"
            logger.warning("%s", self._disabled_reason)
            return None

        if _is_reparse_or_link(parent_dir):
            self._disabled_reason = f"Refusing audit write to symlink/reparse directory: {parent_dir}"
            logger.warning("%s", self._disabled_reason)
            return None

        if _is_reparse_or_link(target_path):
            self._disabled_reason = f"Refusing audit write to symlink/reparse file: {target_path}"
            logger.warning("%s", self._disabled_reason)
            return None

        try:
            handler = RotatingFileHandler(
                filename=target_path,
                mode="a",
                maxBytes=self._max_bytes,
                backupCount=self._backup_count,
                encoding="utf-8",
                delay=True,
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._handler = handler
            return handler
        except OSError as exc:
            self._disabled_reason = f"Could not initialize audit handler ({target_path}): {exc}"
            logger.warning("%s", self._disabled_reason)
            return None

    def log_event(
        self,
        *,
        source: str,
        action_id: str,
        params: Optional[Dict[str, Any]] = None,
        risk_tier: Optional[str] = None,
        outcome: str,
        rejection_reason: Optional[str] = None,
        restore_point_status: str = "not_required",
        sequence_number: Optional[int] = None,
        restore_point_timestamp: Optional[str] = None,
        downgrade_reason: Optional[str] = None,
        exit_code: Optional[int] = None,
        duration_ms: int = 0,
    ) -> bool:
        """Append one structured JSONL audit record. Returns False on failure."""
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "app_version": __version__,
            "source": source,
            "action_id": action_id,
            "params": params if params is not None else {},
            "risk_tier": risk_tier,
            "outcome": outcome,
            "rejection_reason": rejection_reason,
            "restore_point_status": restore_point_status,
            "sequence_number": sequence_number,
            "restore_point_timestamp": restore_point_timestamp,
            "downgrade_reason": downgrade_reason,
            "exit_code": exit_code,
            "duration_ms": int(duration_ms),
        }

        handler = self._ensure_handler()
        if handler is None:
            return False

        try:
            line = json.dumps(record, ensure_ascii=False)
            log_record = logging.LogRecord(
                name="super_diagnostic.audit",
                level=logging.INFO,
                pathname="",
                lineno=0,
                msg=line,
                args=(),
                exc_info=None,
            )
            handler.emit(log_record)
            handler.flush()
            return True
        except OSError as exc:
            logger.warning("Audit log write failed: %s", exc)
            return False

    def close(self) -> None:
        """Close and detach the underlying handler (safe for Windows cleanup)."""
        if self._handler is not None:
            try:
                self._handler.flush()
                self._handler.close()
            except OSError:
                pass
            finally:
                self._handler = None

    def __enter__(self) -> "AuditLogger":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
