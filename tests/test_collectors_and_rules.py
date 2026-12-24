"""Unit tests for Phase 1 paths, cancellable subprocess helper, collectors, and 6 offline rules."""

import json
import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from src import paths
from src.actions.process import SubprocessResult, run_cancellable_subprocess
from src.collectors import collect_all_telemetry, native, ps_batch
from src.rules import evaluate_rules


def test_logs_dir_default_does_not_create_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    target = paths.logs_dir()
    assert target == os.path.join(str(tmp_path), "SuperDiagnosticTool", "logs")
    assert not os.path.exists(target)

    created = paths.logs_dir(create=True)
    assert created == target
    assert os.path.isdir(created)


def test_run_cancellable_subprocess_utf8_and_utf16le():
    res_utf8 = run_cancellable_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write('café ✓'.encode('utf-8'))"],
        timeout_s=10,
        encoding="utf-8",
    )
    assert res_utf8.returncode == 0
    assert not res_utf8.timed_out
    assert res_utf8.stdout == "café ✓"

    res_u16 = run_cancellable_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write('hello sfc'.encode('utf-16-le'))"],
        timeout_s=10,
        encoding="utf-16-le",
    )
    assert res_u16.returncode == 0
    assert res_u16.stdout == "hello sfc"


def test_run_cancellable_subprocess_timeout_kills_process():
    res = run_cancellable_subprocess(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout_s=0.3,
    )
    assert res.timed_out is True
    assert res.returncode != 0


def test_run_cancellable_subprocess_keyboard_interrupt_kills_and_reraises():
    mock_proc = MagicMock()
    mock_proc.communicate.side_effect = KeyboardInterrupt()
    mock_proc.poll.return_value = None
    with patch("src.actions.process.subprocess.Popen", return_value=mock_proc):
        with pytest.raises(KeyboardInterrupt):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], timeout_s=5)
    mock_proc.kill.assert_called()
    mock_proc.wait.assert_called()


def test_ps_batch_script_uses_bom_free_utf8_and_separate_level1_queries():
    script = ps_batch.build_ps_batch_script("complete")
    assert "[System.Text.UTF8Encoding]::new($false)" in script
    assert "$ProgressPreference = 'SilentlyContinue'" in script
    assert "NoMatchingEventsFound,*" in script
    assert "events_critical_72h" in script
    assert "events_error_72h" in script
    assert "-Level 1" in script
    assert "-Level 2" in script
    assert "Win32_Process.CommandLine" not in script
    assert "Get-PhysicalDisk" in script
    assert "Win32_VideoController" in script

    deep_script = ps_batch.build_ps_batch_script("deep")
    assert "Get-PhysicalDisk" not in deep_script
    assert "Win32_VideoController" not in deep_script


def test_ps_batch_handles_bom_json_wifi_and_event_error_unwrap():
    payload = {
        "defender": {"AntivirusEnabled": True},
        "wifi_raw": "Signal : 78%\r\nSeñal : 42%",
        "events_critical_72h": {
            "system": [],
            "application": [{"_error": "Access denied"}],
        },
        "events_error_72h": {
            "system": [{"Level": 2, "Id": 1001, "Message": "Err"}],
            "application": [],
        },
    }
    raw_bom = "\ufeff" + json.dumps(payload)
    fake = SubprocessResult(returncode=0, stdout=raw_bom, stderr="", timed_out=False, duration_ms=120)
    with patch("src.collectors.ps_batch.run_cancellable_subprocess", return_value=fake):
        parsed = ps_batch.collect_ps_batch("complete", timeout_s=15.0)

    assert "_batch_error" not in parsed
    assert parsed["wifi"]["signal_percents"] == [78, 42]
    assert parsed["events_critical_72h"]["system"] == []
    assert parsed["events_critical_72h"]["application"] == {"_error": "Access denied"}


def test_ps_batch_timeout_and_invalid_json_return_batch_error():
    timed_out = SubprocessResult(returncode=-1, stdout="", stderr="", timed_out=True, duration_ms=15000)
    with patch("src.collectors.ps_batch.run_cancellable_subprocess", return_value=timed_out):
        assert "_batch_error" in ps_batch.collect_ps_batch("complete", timeout_s=15.0)

    bad_json = SubprocessResult(returncode=0, stdout="not-json", stderr="", timed_out=False, duration_ms=50)
    with patch("src.collectors.ps_batch.run_cancellable_subprocess", return_value=bad_json):
        assert "_batch_error" in ps_batch.collect_ps_batch("complete", timeout_s=15.0)


def test_native_process_iter_never_requests_cmdline():
    requested_attrs = []

    def fake_iter(attrs=None):
        requested_attrs.append(list(attrs or []))
        return []

    with patch("src.collectors.native.psutil.process_iter", side_effect=fake_iter):
        native.prime_cpu_sampling()
        native._collect_memory_and_processes()

    assert requested_attrs
    for attrs in requested_attrs:
        assert "cmdline" not in attrs


def test_collect_all_telemetry_quick_skips_ps_batch():
    with patch("src.collectors.collect_ps_batch") as mock_ps, \
         patch("src.collectors.prime_cpu_sampling", return_value={"overall_percent": 10.0, "procs": {}}), \
         patch("src.collectors.collect_native_telemetry", return_value={"system": {}}):
        data = collect_all_telemetry("quick")
    mock_ps.assert_not_called()
    assert data["ps_batch"] == {}


def test_rules_low_disk_space_warning_and_critical():
    warn = evaluate_rules({
        "disks": [
            {"mountpoint": "C:\\", "free_gib": 9.0, "free_percent": 12.0, "total_gib": 80.0},
            {"mountpoint": "D:\\", "free_gib": 1.0, "free_percent": 1.0, "total_gib": 100.0},
        ]
    })
    assert len(warn) == 1
    assert warn[0].rule_id == "low_disk_space"
    assert warn[0].severity == "warning"
    assert warn[0].recommended_actions == ["clear_temp_files"]

    crit = evaluate_rules({
        "disks": [{"mountpoint": "C:\\", "free_gib": 4.0, "free_percent": 4.0, "total_gib": 100.0}]
    })
    assert crit[0].severity == "critical"


def test_rules_memory_and_sustained_cpu():
    findings = evaluate_rules({
        "memory": {
            "percent": 92.5,
            "top_ram_processes": [{"name": "chrome.exe", "memory_mib": 2048.0}],
        },
        "cpu": {
            "overall_percent_start": 94.0,
            "overall_percent_end": 91.0,
            "top_cpu_processes": [{"name": "worker.exe", "cpu_percent": 80.0}],
        },
    })
    ids = {f.rule_id for f in findings}
    assert ids == {"high_memory_pressure", "sustained_cpu_saturation"}

    # Single transient spike should NOT trigger sustained_cpu_saturation
    transient = evaluate_rules({
        "cpu": {"overall_percent_start": 95.0, "overall_percent_end": 30.0, "top_cpu_processes": []}
    })
    assert transient == []


def test_rules_network_dns_vs_tcp53_only():
    dns_fail = evaluate_rules({
        "network": {
            "dns_probe_host": "dns.google",
            "dns_resolved": False,
            "dns_error": "getaddrinfo failed",
            "tcp_probes": {"8.8.8.8:53": {"reachable": False}},
        }
    })
    assert len(dns_fail) == 1
    assert dns_fail[0].severity == "critical"
    assert dns_fail[0].recommended_actions == ["flush_dns", "reset_winsock"]

    tcp_blocked = evaluate_rules({
        "network": {
            "dns_probe_host": "dns.google",
            "dns_resolved": True,
            "dns_error": None,
            "tcp_probes": {
                "8.8.8.8:53": {"reachable": False},
                "1.1.1.1:53": {"reachable": False},
            },
        }
    })
    assert len(tcp_blocked) == 1
    assert tcp_blocked[0].severity == "info"
    assert tcp_blocked[0].recommended_actions == []


def test_rules_critical_event_errors_and_graceful_skip():
    # Batch error -> info skip
    skipped = evaluate_rules({"ps_batch": {"_batch_error": "timed out"}})
    assert len(skipped) == 1
    assert skipped[0].rule_id == "critical_event_errors"
    assert skipped[0].severity == "info"
    assert skipped[0].recommended_actions == []

    # Healthy empty arrays -> zero findings
    healthy = evaluate_rules({
        "ps_batch": {
            "events_critical_72h": {"system": [], "application": []},
            "events_error_72h": {"system": [{"Level": 2}], "application": []},
        }
    })
    assert healthy == []

    # Level 1 event present -> critical recommendation
    found = evaluate_rules({
        "ps_batch": {
            "events_critical_72h": {
                "system": [{"Level": 1, "Id": 41, "Message": "Kernel-Power"}],
                "application": [],
            }
        }
    })
    assert len(found) == 1
    assert found[0].severity == "critical"
    assert found[0].recommended_actions == ["run_sfc_scan", "run_dism_restorehealth"]


def test_rules_pending_reboot_confidence_levels():
    high = evaluate_rules({
        "pending_reboot": {
            "cbs_reboot_pending": True,
            "wu_reboot_required": False,
            "pending_file_rename_operations": [],
        }
    })
    assert len(high) == 1
    assert high[0].severity == "warning"

    low = evaluate_rules({
        "pending_reboot": {
            "cbs_reboot_pending": False,
            "wu_reboot_required": False,
            "pending_file_rename_operations": [r"\??\C:\temp\a.tmp"],
        }
    })
    assert len(low) == 1
    assert low[0].severity == "info"
