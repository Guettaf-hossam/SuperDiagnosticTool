"""Unit tests for AuditLogger (lazy init, schema, rotation, reparse safety, cleanup)."""

import json
import os
from unittest.mock import patch

from src.safety.audit import AuditLogger


def test_audit_logger_is_lazy_and_writes_expected_schema(tmp_path):
    log_path = tmp_path / "logs" / "audit.jsonl"
    audit = AuditLogger(log_path=str(log_path), session_id="sess123")
    try:
        assert not log_path.parent.exists()
        assert not log_path.exists()

        ok = audit.log_event(
            source="rule",
            action_id="flush_dns",
            params={},
            risk_tier="reversible",
            outcome="executed",
            restore_point_status="not_required",
            exit_code=0,
            duration_ms=42,
        )
        assert ok is True
        assert log_path.exists()

        lines = log_path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        rec = json.loads(lines[0])
        expected_keys = {
            "timestamp_utc",
            "session_id",
            "app_version",
            "source",
            "action_id",
            "params",
            "risk_tier",
            "outcome",
            "rejection_reason",
            "restore_point_status",
            "sequence_number",
            "restore_point_timestamp",
            "downgrade_reason",
            "exit_code",
            "duration_ms",
        }
        assert set(rec.keys()) == expected_keys
        assert rec["session_id"] == "sess123"
        assert rec["action_id"] == "flush_dns"
        assert rec["exit_code"] == 0
        assert rec["duration_ms"] == 42
    finally:
        audit.close()


def test_audit_logger_rotates_with_three_backups(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=str(log_path), max_bytes=400, backup_count=3)
    try:
        for idx in range(25):
            assert audit.log_event(
                source="ai",
                action_id="clear_temp_files",
                params={"idx": idx, "pad": "x" * 100},
                risk_tier="reversible",
                outcome="executed",
                exit_code=0,
                duration_ms=idx,
            )
    finally:
        audit.close()

    assert log_path.exists()
    assert (tmp_path / "audit.jsonl.1").exists()
    assert (tmp_path / "audit.jsonl.2").exists()
    assert (tmp_path / "audit.jsonl.3").exists()
    assert not (tmp_path / "audit.jsonl.4").exists()


def test_audit_logger_refuses_reparse_point_and_handles_oserror(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=str(log_path))
    try:
        with patch("src.safety.audit._is_reparse_or_link", return_value=True):
            assert audit.log_event(source="ai", action_id="flush_dns", outcome="rejected") is False
        assert not log_path.exists()
    finally:
        audit.close()

    audit_err = AuditLogger(log_path=str(tmp_path / "blocked" / "audit.jsonl"))
    try:
        with patch("src.safety.audit.os.makedirs", side_effect=OSError("disk full")):
            assert audit_err.log_event(source="ai", action_id="flush_dns", outcome="executed") is False
    finally:
        audit_err.close()
