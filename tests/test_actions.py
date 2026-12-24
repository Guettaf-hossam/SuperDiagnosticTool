"""Unit tests for the 8-action registry and safety containment invariants."""

import os
import stat
from unittest.mock import MagicMock, patch

import psutil
import pytest

from src.actions import (
    ALLOWED_SERVICES,
    RiskTier,
    SubprocessResult,
    build_default_registry,
)
from src.actions import catalog


def test_registry_has_exact_8_actions_and_7_allowed_services():
    reg = build_default_registry()
    assert reg.list_action_ids() == sorted([
        "flush_dns",
        "renew_dhcp_lease",
        "clear_temp_files",
        "restart_safe_service",
        "run_sfc_scan",
        "run_dism_restorehealth",
        "reset_winsock",
        "reset_tcpip_stack",
    ])
    assert ALLOWED_SERVICES == (
        "Spooler",
        "WSearch",
        "wuauserv",
        "bits",
        "Dhcp",
        "AudioSrv",
        "bthserv",
    )
    assert "Dnscache" not in ALLOWED_SERVICES
    assert reg.get("flush_dns").risk_tier == RiskTier.REVERSIBLE
    assert reg.get("run_sfc_scan").risk_tier == RiskTier.REQUIRES_RESTORE_POINT


def test_registry_rejects_unknown_action_and_disallowed_services():
    reg = build_default_registry()
    ok, reason, _ = reg.validate("run_arbitrary_ps", {"cmd": "whoami"})
    assert ok is False
    assert "Unknown" in reason

    res = reg.execute("run_arbitrary_ps")
    assert res.ok is False
    assert res.exit_code is None

    for forbidden in ("WinDefend", "mpssvc", "EventLog", "Dnscache", "lsass", ""):
        ok_svc, _, _ = reg.validate("restart_safe_service", {"service_name": forbidden})
        assert ok_svc is False, f"{forbidden!r} must be rejected"

    ok_extra, _, _ = reg.validate("flush_dns", {"service_name": "Spooler"})
    assert ok_extra is False


def test_validate_temp_root_rejects_dangerous_paths(tmp_path):
    assert catalog._validate_temp_root("")[0] is False
    assert catalog._validate_temp_root("C:\\")[0] is False
    assert catalog._validate_temp_root(r"C:\Windows")[0] is False
    assert catalog._validate_temp_root(r"C:\Windows\System32")[0] is False

    good_temp = tmp_path / "Temp"
    good_temp.mkdir()
    ok, resolved = catalog._validate_temp_root(str(good_temp))
    assert ok is True
    assert os.path.normcase(resolved) == os.path.normcase(os.path.realpath(str(good_temp)))


def test_clear_temp_files_prunes_reparse_directories_before_descent(tmp_path, monkeypatch):
    temp_root = tmp_path / "UserTemp"
    temp_root.mkdir()
    victim_dir = tmp_path / "Victim"
    victim_dir.mkdir()
    victim_file = victim_dir / "keep.txt"
    victim_file.write_text("do not delete", encoding="utf-8")

    # Normal temp file and nested dir (should be deleted)
    normal_file = temp_root / "old.tmp"
    normal_file.write_text("temp", encoding="utf-8")
    nested = temp_root / "sub"
    nested.mkdir()
    (nested / "a.tmp").write_text("x", encoding="utf-8")

    # Pretend this subdirectory inside Temp is an NTFS junction (reparse point)
    fake_junction = temp_root / "junction_to_victim"
    fake_junction.mkdir()
    sentinel = fake_junction / "must_not_be_touched.txt"
    sentinel.write_text("safe", encoding="utf-8")

    orig_is_reparse = catalog._is_reparse_or_link

    def fake_is_reparse(path: str) -> bool:
        if os.path.normcase(os.path.abspath(path)) == os.path.normcase(str(fake_junction)):
            return True
        return orig_is_reparse(path)

    monkeypatch.setenv("TEMP", str(temp_root))
    monkeypatch.setenv("SystemRoot", str(tmp_path / "NoWindowsHere"))
    with patch("src.actions.catalog._is_reparse_or_link", side_effect=fake_is_reparse):
        res = build_default_registry().execute("clear_temp_files")

    assert res.ok is True
    assert temp_root.exists()  # root itself never removed
    assert not normal_file.exists()
    assert not nested.exists()
    assert sentinel.exists()  # pruned BEFORE descent!
    assert victim_file.exists()


def test_clear_temp_files_commonpath_rejects_sibling_prefix(tmp_path):
    root = tmp_path / "Temp"
    sibling = tmp_path / "Temp2" / "evil.txt"
    assert catalog._is_within_root(str(root), str(sibling)) is False


def test_restart_safe_service_polls_stopped_then_running():
    statuses = iter(["running", "stop_pending", "stopped", "start_pending", "running"])

    def fake_win_service_get(_name):
        svc = MagicMock()
        svc.status.return_value = next(statuses)
        return svc

    ok_cmd = SubprocessResult(returncode=0, stdout="OK", stderr="", timed_out=False, duration_ms=10)
    with patch("src.actions.catalog.psutil.win_service_get", side_effect=fake_win_service_get), \
         patch("src.actions.catalog.run_cancellable_subprocess", return_value=ok_cmd) as mock_run, \
         patch("src.actions.catalog.time.sleep"):
        res = build_default_registry().execute("restart_safe_service", {"service_name": "Spooler"})

    assert res.ok is True
    calls = [c.args[0] for c in mock_run.call_args_list]
    assert calls == [["sc.exe", "stop", "Spooler"], ["sc.exe", "start", "Spooler"]]


def test_restart_safe_service_handles_missing_and_disabled_service():
    with patch("src.actions.catalog.psutil.win_service_get", side_effect=psutil.NoSuchProcess(0)):
        res = build_default_registry().execute("restart_safe_service", {"service_name": "Spooler"})
    assert res.ok is False
    assert "unavailable" in res.message

    statuses = iter(["stopped"])
    def fake_get(_name):
        svc = MagicMock()
        svc.status.return_value = next(statuses)
        return svc

    err_1058 = SubprocessResult(returncode=1058, stdout="", stderr="disabled", timed_out=False, duration_ms=10)
    with patch("src.actions.catalog.psutil.win_service_get", side_effect=fake_get), \
         patch("src.actions.catalog.run_cancellable_subprocess", return_value=err_1058):
        res_dis = build_default_registry().execute("restart_safe_service", {"service_name": "wuauserv"})
    assert res_dis.ok is False
    assert res_dis.exit_code == 1058


def test_sfc_uses_utf16le_and_netsh_handles_exit_one_and_reboot():
    ok_res = SubprocessResult(returncode=0, stdout="ok", stderr="", timed_out=False, duration_ms=10)
    with patch("src.actions.catalog.run_cancellable_subprocess", return_value=ok_res) as mock_run:
        res_sfc = build_default_registry().execute("run_sfc_scan")
    assert res_sfc.ok is True
    assert mock_run.call_args.kwargs["encoding"] == "utf-16-le"
    assert mock_run.call_args.kwargs["timeout_s"] == 1800.0

    exit1 = SubprocessResult(returncode=1, stdout="partial", stderr="", timed_out=False, duration_ms=20)
    with patch("src.actions.catalog.run_cancellable_subprocess", return_value=exit1):
        res_ip = build_default_registry().execute("reset_tcpip_stack")
    assert res_ip.ok is True
    assert res_ip.exit_code == 1
    assert res_ip.reboot_required is True

    with patch("src.actions.catalog.run_cancellable_subprocess", return_value=ok_res):
        res_ws = build_default_registry().execute("reset_winsock")
    assert res_ws.ok is True
    assert res_ws.reboot_required is True
