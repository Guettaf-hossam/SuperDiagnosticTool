"""Unit tests for verify-or-create System Restore Point gate + live PS 5.1 syntax check."""

import datetime
import json
import subprocess
from unittest.mock import patch

import pytest

from src.actions.process import SubprocessResult
from src.collectors.ps_batch import build_ps_batch_script
from src.safety.restore_point import (
    CREATE_RESTORE_POINT_SCRIPT,
    QUERY_RESTORE_POINTS_SCRIPT,
    RestorePointManager,
)


def _ps_syntax_errors(script_text: str) -> list:
    """Validate PowerShell 5.1 syntax via System.Management.Automation.Language.Parser."""
    checker = r"""
$code = [Console]::In.ReadToEnd()
$errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$errors)
$msgs = @($errors | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" })
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::Out.Write((ConvertTo-Json -InputObject $msgs -Compress))
"""
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", checker],
        input=script_text.encode("utf-8"),
        capture_output=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    return json.loads(proc.stdout.decode("utf-8-sig"))


@pytest.mark.parametrize(
    "label,script",
    [
        ("ps_batch_complete", build_ps_batch_script("complete")),
        ("ps_batch_deep", build_ps_batch_script("deep")),
        ("rp_query", QUERY_RESTORE_POINTS_SCRIPT),
        ("rp_create", CREATE_RESTORE_POINT_SCRIPT),
    ],
)
def test_embedded_powershell_scripts_parse_cleanly_in_ps51(label, script):
    errors = _ps_syntax_errors(script)
    assert errors == [], f"PowerShell syntax errors in {label}: {errors}"


def test_ensure_restore_point_created_when_sequence_advances():
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    pre = SubprocessResult(0, json.dumps([]), "", False, 10)
    create = SubprocessResult(0, '{"ok":true}', "", False, 50)
    post = SubprocessResult(
        0,
        json.dumps([{"SequenceNumber": 7, "Description": "SuperDiagnosticTool Pre-Repair", "CreationTime": now_iso}]),
        "",
        False,
        10,
    )
    with patch("src.safety.restore_point.run_cancellable_subprocess", side_effect=[pre, create, post]) as mock_run:
        outcome = RestorePointManager.ensure_restore_point("Custom 'Desc'")

    assert outcome.status == "created"
    assert outcome.sequence_number == 7
    assert outcome.timestamp_utc == now_iso
    assert mock_run.call_args_list[1].kwargs["env"]["SDT_RP_DESC"] == "Custom 'Desc'"
    assert mock_run.call_args_list[1].kwargs["timeout_s"] == 120.0
    assert mock_run.call_args_list[0].kwargs["timeout_s"] == 30.0


def test_ensure_restore_point_verified_when_throttled_under_24h():
    recent = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=3)).isoformat()
    rp_json = json.dumps([
        {"SequenceNumber": 12, "Description": "Windows Update", "CreationTime": recent}
    ])
    pre = SubprocessResult(0, "\ufeff" + rp_json, "", False, 10)
    throttled = SubprocessResult(0, '{"ok":true}', "", False, 20)
    post = SubprocessResult(0, rp_json, "", False, 10)

    with patch("src.safety.restore_point.run_cancellable_subprocess", side_effect=[pre, throttled, post]):
        outcome = RestorePointManager.ensure_restore_point()

    assert outcome.status == "verified"
    assert outcome.sequence_number == 12
    assert outcome.timestamp_utc == recent


def test_ensure_restore_point_downgrades_when_disabled_or_stale():
    stale = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=48)).isoformat()
    rp_json = json.dumps([{"SequenceNumber": 5, "Description": "Old", "CreationTime": stale}])
    pre = SubprocessResult(0, rp_json, "", False, 10)
    fail_create = SubprocessResult(0, '{"ok":false,"error":"System Protection is disabled"}', "", False, 10)
    post = SubprocessResult(0, rp_json, "", False, 10)

    with patch("src.safety.restore_point.run_cancellable_subprocess", side_effect=[pre, fail_create, post]):
        outcome = RestorePointManager.ensure_restore_point()

    assert outcome.status == "downgraded"
    assert outcome.sequence_number is None
    assert "System Protection" in (outcome.instructions or "")
    assert "disabled" in outcome.reason
