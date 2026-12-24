"""System Restore Point Manager for safe system modifications."""

from dataclasses import dataclass
import datetime
import json
import os
from typing import List, Literal, Optional, Tuple

from src.actions.process import run_cancellable_subprocess

_PS_CMD = [
    "powershell.exe",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
    "-",
]

QUERY_RESTORE_POINTS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

try {
    $points = @(Get-ComputerRestorePoint -ErrorAction Stop | ForEach-Object {
        $dt = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$_.CreationTime).ToUniversalTime().ToString('o')
        [ordered]@{
            SequenceNumber = [int]$_.SequenceNumber
            Description    = [string]$_.Description
            CreationTime   = $dt
        }
    })
    $json = ConvertTo-Json -InputObject $points -Depth 3 -Compress
    [Console]::Out.Write($json)
} catch {
    $err = [ordered]@{ _error = [string]$_.Exception.Message }
    [Console]::Out.Write((ConvertTo-Json -InputObject $err -Compress))
}
"""

CREATE_RESTORE_POINT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

try {
    $desc = if ($env:SDT_RP_DESC) { [string]$env:SDT_RP_DESC } else { 'SuperDiagnosticTool Pre-Repair' }
    Checkpoint-Computer -Description $desc -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
    [Console]::Out.Write('{"ok":true}')
} catch {
    $err = [ordered]@{ ok = $false; error = [string]$_.Exception.Message }
    [Console]::Out.Write((ConvertTo-Json -InputObject $err -Compress))
}
"""

_ENABLE_PROTECTION_INSTRUCTIONS = (
    "Enable System Protection before running this repair: "
    "Control Panel > System > System Protection > Configure > "
    "Turn on system protection (allocate disk space) and click OK."
)


@dataclass(frozen=True)
class RestorePointOutcome:
    """Result of the verify-or-create System Restore Point gate."""

    status: Literal["created", "verified", "downgraded"]
    sequence_number: Optional[int]
    timestamp_utc: Optional[str]
    reason: str
    instructions: Optional[str] = None


def _parse_iso_utc(raw: str) -> Optional[datetime.datetime]:
    if not raw:
        return None
    normalized = raw.replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _query_restore_points(timeout_s: float = 30.0) -> Tuple[Optional[List[dict]], str]:
    res = run_cancellable_subprocess(
        _PS_CMD,
        timeout_s=timeout_s,
        encoding="utf-8-sig",
        errors="replace",
        stdin_text=QUERY_RESTORE_POINTS_SCRIPT,
    )
    if res.timed_out:
        return None, f"Get-ComputerRestorePoint timed out after {timeout_s:.0f}s"
    raw = res.stdout.lstrip("\ufeff").strip()
    if not raw:
        detail = res.stderr.strip() or f"exit code {res.returncode}"
        return None, f"Get-ComputerRestorePoint returned no output: {detail}"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"Get-ComputerRestorePoint returned invalid JSON: {exc}"
    if isinstance(parsed, dict):
        if "_error" in parsed:
            return None, str(parsed["_error"])
        return [parsed], ""
    if isinstance(parsed, list):
        return parsed, ""
    return None, "Unexpected JSON structure from Get-ComputerRestorePoint"


class RestorePointManager:
    """Manages Windows System Restore Points for safe rollback."""

    @staticmethod
    def ensure_restore_point(
        description: str = "SuperDiagnosticTool Pre-Repair",
        *,
        max_age_hours: float = 24.0,
    ) -> RestorePointOutcome:
        """Verify or create a restore point younger than ``max_age_hours``.

        Never touches ``SystemRestorePointCreationFrequency`` and never filters
        out non-SuperDiagnostic restore points when checking the 24 h throttle.
        """
        pre_points, pre_err = _query_restore_points(timeout_s=30.0)
        if pre_points is None:
            pre_points = []
        pre_seq = max(
            (int(p.get("SequenceNumber", 0)) for p in pre_points if isinstance(p, dict)),
            default=0,
        )

        env = os.environ.copy()
        env["SDT_RP_DESC"] = description
        create_res = run_cancellable_subprocess(
            _PS_CMD,
            timeout_s=120.0,
            encoding="utf-8-sig",
            errors="replace",
            stdin_text=CREATE_RESTORE_POINT_SCRIPT,
            env=env,
        )

        post_points, post_err = _query_restore_points(timeout_s=30.0)
        if post_points is None:
            detail = post_err or pre_err or create_res.stderr.strip() or "unable to verify restore points"
            return RestorePointOutcome(
                status="downgraded",
                sequence_number=None,
                timestamp_utc=None,
                reason=f"System Restore Point verification failed: {detail}",
                instructions=_ENABLE_PROTECTION_INSTRUCTIONS,
            )

        best_seq = 0
        best_ts: Optional[str] = None
        best_dt: Optional[datetime.datetime] = None
        for pt in post_points:
            if not isinstance(pt, dict):
                continue
            try:
                seq = int(pt.get("SequenceNumber", 0))
            except (TypeError, ValueError):
                continue
            ts_str = str(pt.get("CreationTime") or "")
            dt = _parse_iso_utc(ts_str)
            if seq >= best_seq:
                best_seq = seq
                best_ts = ts_str or None
                best_dt = dt

        if best_seq > pre_seq and best_seq > 0:
            return RestorePointOutcome(
                status="created",
                sequence_number=best_seq,
                timestamp_utc=best_ts,
                reason="Created a new System Restore Point.",
            )

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        if best_seq > 0 and best_dt is not None:
            age_hours = (now_utc - best_dt).total_seconds() / 3600.0
            if 0.0 <= age_hours <= max_age_hours or age_hours < 0.0:
                return RestorePointOutcome(
                    status="verified",
                    sequence_number=best_seq,
                    timestamp_utc=best_ts,
                    reason=f"Verified existing restore point #{best_seq} ({age_hours:.1f} h old).",
                )

        create_err = "Windows did not create a new restore point"
        raw_create = create_res.stdout.lstrip("\ufeff").strip()
        if raw_create:
            try:
                parsed_create = json.loads(raw_create)
                if isinstance(parsed_create, dict) and parsed_create.get("error"):
                    create_err = str(parsed_create["error"])
            except json.JSONDecodeError:
                pass
        if create_res.timed_out:
            create_err = "Checkpoint-Computer timed out after 120s"

        return RestorePointOutcome(
            status="downgraded",
            sequence_number=None,
            timestamp_utc=None,
            reason=f"No restore point newer than {max_age_hours:.0f} h verified ({create_err}).",
            instructions=_ENABLE_PROTECTION_INSTRUCTIONS,
        )
