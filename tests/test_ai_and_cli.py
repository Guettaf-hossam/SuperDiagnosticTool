"""Tests for Phase 3: google-genai schema/client, CLI offline flow, UAC shim, CredentialVault."""

import json
import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from google.genai import errors as genai_errors
from google.genai import types
from pydantic import ValidationError
import pytest

from src import cli
from src.ai import (
    DiagnosticResponse,
    FallbackResult,
    analyze_with_gemini,
    build_generation_config,
)
from src.rules import RuleFinding
from src.safety.restore_point import RestorePointOutcome
from src.security.credential_vault import CredentialVault
import super_diagnose_v2


def test_google_genai_schema_conversion_accepts_diagnostic_response():
    cfg = build_generation_config()
    assert cfg.response_mime_type == "application/json"
    assert cfg.response_schema is not None

    # Verify strict extra="forbid" rejects unknown keys on model_validate_json
    bad_payload = json.dumps({
        "summary": "ok",
        "root_causes": [],
        "simple_actions": [],
        "service_restart_actions": [],
        "advisory_steps": [],
        "unexpected_extra": "boom",
    })
    with pytest.raises(ValidationError):
        DiagnosticResponse.model_validate_json(bad_payload)

    # Verify disallowed service name (e.g., WinDefend / Dnscache) is rejected
    bad_svc = json.dumps({
        "summary": "ok",
        "root_causes": [],
        "simple_actions": [],
        "service_restart_actions": [{"service_name": "Dnscache", "rationale": "x"}],
        "advisory_steps": [],
    })
    with pytest.raises(ValidationError):
        DiagnosticResponse.model_validate_json(bad_svc)


def test_gemini_client_handles_valid_json_and_retries_429():
    valid_json = json.dumps({
        "summary": "DNS issue detected.",
        "root_causes": [{"title": "Stale cache", "severity": "warning", "evidence": "Lookup failed"}],
        "simple_actions": [{"action_id": "flush_dns", "rationale": "Clear cache"}],
        "service_restart_actions": [{"service_name": "Spooler", "rationale": "Example"}],
        "advisory_steps": [{"title": "Check router", "description": "Restart router", "manual_command": ""}],
    })
    rate_err = genai_errors.APIError(429, {"error": {"message": "quota exceeded"}})
    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = [
        rate_err,
        SimpleNamespace(parsed=None, text=valid_json),
    ]
    with patch("src.ai.gemini_client.genai.Client", return_value=fake_client), \
         patch("src.ai.gemini_client.time.sleep") as mock_sleep:
        out = analyze_with_gemini("AIza" + "A" * 35, {"cpu": {}}, "slow net")

    assert isinstance(out, DiagnosticResponse)
    assert out.simple_actions[0].action_id == "flush_dns"
    mock_sleep.assert_called_once_with(2.0)


@pytest.mark.parametrize(
    "exc",
    [
        genai_errors.APIError(401, {"error": {"message": "invalid key AIza" + "Z" * 35}}),
        genai_errors.APIError(429, {"error": {"message": "quota exhausted"}}),
        ConnectionError("network unreachable"),
        TimeoutError("request timed out"),
    ],
)
def test_gemini_client_returns_scrubbed_fallback_on_errors(exc):
    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = exc
    with patch("src.ai.gemini_client.genai.Client", return_value=fake_client), \
         patch("src.ai.gemini_client.time.sleep"):
        out = analyze_with_gemini("AIza" + "A" * 35, {}, "problem")

    assert isinstance(out, FallbackResult)
    assert "AIza" + "Z" * 35 not in out.reason


def test_gemini_client_returns_fallback_on_invalid_json():
    fake_client = MagicMock()
    fake_client.models.generate_content.return_value = SimpleNamespace(parsed=None, text="{invalid json")
    with patch("src.ai.gemini_client.genai.Client", return_value=fake_client):
        out = analyze_with_gemini("AIza" + "A" * 35, {}, "problem")
    assert isinstance(out, FallbackResult)
    assert "invalid structured output" in out.reason.lower()


def test_cli_offline_skips_google_genai_import(tmp_path, monkeypatch):
    env = os.environ.copy()
    env["LOCALAPPDATA"] = str(tmp_path)
    script = (
        "import sys\n"
        "from unittest.mock import patch\n"
        "from src import cli\n"
        "with patch('src.cli.Prompt.ask', return_value='Health check'), "
        "patch('src.cli.Confirm.ask', return_value=False), "
        "patch('src.cli.collect_all_telemetry', return_value={'disks': []}), "
        "patch('src.cli.evaluate_rules', return_value=[]):\n"
        "    rc = cli.run(['--offline'])\n"
        "assert rc == 0, rc\n"
        "assert 'google.genai' not in sys.modules, 'google.genai was imported in --offline!'\n"
        "print('OFFLINE_OK')\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, env=env, timeout=20)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "OFFLINE_OK" in proc.stdout


def test_cli_interactive_continue_in_offline_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with patch("src.cli.CredentialVault.retrieve", return_value=None), \
         patch("src.cli._legacy_key_paths", return_value=()), \
         patch("src.cli.Prompt.ask", side_effect=["2", "General check"]), \
         patch("src.cli.Confirm.ask", return_value=False), \
         patch("src.cli.collect_all_telemetry", return_value={}), \
         patch("src.cli.evaluate_rules", return_value=[]):
        rc = cli.run([])
    assert rc == 0


def test_relaunch_as_admin_preserves_offline_flag(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["super_diagnose_v2.py", "--offline"])
    monkeypatch.setattr(super_diagnose_v2, "is_frozen", lambda: True)
    captured = {}

    def fake_shell_exec(_hwnd, verb, exe, params, _dir, _show):
        captured["verb"] = verb
        captured["exe"] = exe
        captured["params"] = params
        return 42

    with patch.object(super_diagnose_v2.ctypes.windll.shell32, "ShellExecuteW", side_effect=fake_shell_exec):
        with pytest.raises(SystemExit) as exc_info:
            super_diagnose_v2.relaunch_as_admin()
    assert exc_info.value.code == 0
    assert captured["verb"] == "runas"
    assert "--offline" in captured["params"]


def test_pre_uac_version_flag_runs_without_elevation():
    proc = subprocess.run(
        [sys.executable, "super_diagnose_v2.py", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "SuperDiagnosticTool" in proc.stdout


def test_downgraded_restore_point_action_appears_in_report_advisory_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    finding = RuleFinding(
        rule_id="critical_event_errors",
        severity="critical",
        title="Critical events",
        evidence="Event 41",
        recommended_actions=["run_sfc_scan"],
    )
    downgraded = RestorePointOutcome(
        status="downgraded",
        sequence_number=None,
        timestamp_utc=None,
        reason="System Protection is disabled",
        instructions="Enable System Protection in Control Panel.",
    )
    with patch("src.cli.collect_all_telemetry", return_value={}), \
         patch("src.cli.evaluate_rules", return_value=[finding]), \
         patch("src.cli.Prompt.ask", return_value="crash"), \
         patch("src.cli.Confirm.ask", side_effect=[True, False]), \
         patch("src.cli.RestorePointManager.ensure_restore_point", return_value=downgraded):
        rc = cli.run(["--offline"])

    assert rc == 0
    reports = list((tmp_path / "SuperDiagnosticTool" / "AI_Reports").glob("Diagnosis_*.html"))
    assert len(reports) == 1
    content = reports[0].read_text(encoding="utf-8")
    assert "Downgraded action: run_sfc_scan" in content
    assert "Enable System Protection" in content


def test_cli_keyboard_interrupt_terminates_active_and_returns_130(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    with patch("src.cli.Prompt.ask", return_value="check"), \
         patch("src.cli.collect_all_telemetry", side_effect=KeyboardInterrupt()), \
         patch("src.cli.terminate_active_process") as mock_term:
        rc = cli.run(["--offline"])
    assert rc == 130
    mock_term.assert_called_once()


def test_credential_vault_migrate_guards(tmp_path):
    key_file = tmp_path / "gemini.key"
    valid_key = "AIza" + "B" * 35
    key_file.write_text(valid_key, encoding="utf-8")

    # Skips overwriting existing valid vault key
    with patch.object(CredentialVault, "retrieve", return_value="AIza" + "C" * 35), \
         patch.object(CredentialVault, "store") as mock_store:
        assert CredentialVault.migrate_from_file(str(key_file)) is False
    mock_store.assert_not_called()

    # Rejects invalid legacy key
    bad_file = tmp_path / "bad.key"
    bad_file.write_text("not-a-valid-key", encoding="utf-8")
    with patch.object(CredentialVault, "retrieve", return_value=None), \
         patch.object(CredentialVault, "store") as mock_store:
        assert CredentialVault.migrate_from_file(str(bad_file)) is False
    mock_store.assert_not_called()

    # Warns loudly when os.remove fails after storing valid key
    with patch.object(CredentialVault, "retrieve", return_value=None), \
         patch.object(CredentialVault, "store", return_value=True), \
         patch("src.security.credential_vault.os.remove", side_effect=OSError("locked")), \
         patch("src.security.credential_vault.logger.warning") as mock_warn:
        assert CredentialVault.migrate_from_file(str(key_file)) is True
    assert any("SECURITY WARNING" in str(c) for c in mock_warn.call_args_list)


def test_credential_vault_accepts_aq_and_legacy_keys_and_normalizes_pastes():
    aq_key = "AQ." + "Ab12_Cd34." * 4
    legacy_key = "AIza" + "B" * 35

    assert CredentialVault.is_valid_api_key(aq_key) is True
    assert CredentialVault.is_valid_api_key(legacy_key) is True
    assert CredentialVault.normalize_api_key(f'GEMINI_API_KEY="{aq_key}"') == aq_key
    assert CredentialVault.normalize_api_key(f"  \ufeff'{aq_key}'\u200b  ") == aq_key
    assert CredentialVault.is_valid_api_key(f'GOOGLE_API_KEY={aq_key}') is True
    assert CredentialVault.is_valid_api_key("short") is False
    assert CredentialVault.is_valid_api_key("AQ.has space inside key value 123456") is False


def test_resolve_api_key_accepts_pasted_aq_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    aq_key = "AQ." + "Xy98_Zw76." * 4

    with patch("src.cli._legacy_key_paths", return_value=()), \
         patch.object(CredentialVault, "retrieve", return_value=None), \
         patch.object(CredentialVault, "store", return_value=True) as mock_store, \
         patch("src.cli.Prompt.ask", return_value="1"), \
         patch("builtins.input", return_value=f'GEMINI_API_KEY="{aq_key}"'):
        resolved = cli._resolve_api_key()

    assert resolved == aq_key
    mock_store.assert_called_once_with(aq_key)
