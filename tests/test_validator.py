"""Adversarial security and contract tests for ScriptValidator."""

import os
import subprocess
import tempfile
import pytest

from src.safety.validator import ScriptValidator


@pytest.mark.parametrize(
    "script",
    [
        "Clear-DnsClientCache",
        "Get-Process | Where-Object { $_.CPU -gt 50 }",
        'Write-Output "Diag — café ✓"',
        r"Remove-Item C:\Temp\report..txt",
        r"Remove-Item C:\Temp\stale.log -Force",
        "sfc /scannow",
    ],
)
def test_benign_scripts_allowed(script):
    is_safe, warnings, risk_score = ScriptValidator.validate(script)
    assert is_safe is True, f"Unexpectedly blocked: {script!r} -> {warnings}"
    assert risk_score < 50


def test_unicode_utf8_stdin_round_trip():
    script = 'Write-Output "Diag — café ✓ 日本語"'
    ast_data, err = ScriptValidator._inspect_ast(script)
    assert err is None
    assert ast_data is not None
    assert isinstance(ast_data["commands"], list)
    assert len(ast_data["commands"]) == 1
    assert ast_data["commands"][0]["arg_literals"] == ["Diag — café ✓ 日本語"]


def test_no_temp_ps1_files_created_during_validation():
    temp_dir = tempfile.gettempdir()
    before = {f for f in os.listdir(temp_dir) if f.lower().endswith(".ps1")}
    is_safe, _, _ = ScriptValidator.validate("Clear-DnsClientCache")
    after = {f for f in os.listdir(temp_dir) if f.lower().endswith(".ps1")}
    assert is_safe is True
    assert after - before == set()


@pytest.mark.parametrize(
    "label,script",
    [
        # Empty / zero-command
        ("empty", ""),
        ("whitespace", "   \n\t  "),
        ("comment_only", "# just a comment"),
        ("drive_qualified_solo", r'${C:\Windows\test.txt} = "x"'),
        ("drive_qualified_paired", r'Write-Output "ok"; ${C:\Windows\win.ini} = "x"'),
        # Syntax error
        ("syntax_error", "if ("),
        # Arg-order, forward slash, colon-bound, bare root, relative wildcard, traversal
        ("arg_order_windows", r"Remove-Item C:\Windows\System32 -Recurse -Force"),
        ("arg_order_path_param", r"Remove-Item -Path C:\Windows -Force -Recurse"),
        ("forward_slash_windows", "Remove-Item C:/Windows -Recurse -Force"),
        ("colon_bound_backtick", r"Remove-Item -Path:C:\Win`dows\System32"),
        ("colon_bound_windows", r"Remove-Item -Path:C:\Windows\System32"),
        ("bare_root_drive", r"Remove-Item C:\ -Recurse"),
        ("bare_root_wildcard", r"Remove-Item C:\* -Recurse"),
        ("bare_root_forward_slash", "Remove-Item C:/ -Recurse"),
        ("relative_wildcard_star", "Remove-Item * -Recurse -Force"),
        ("relative_wildcard_dot_slash", r"Remove-Item .\* -Recurse -Force"),
        ("relative_dot", "Remove-Item . -Recurse -Force"),
        ("relative_root_backslash", r"Remove-Item \ -Recurse -Force"),
        ("relative_root_slash", "Remove-Item / -Recurse -Force"),
        ("path_traversal", r"Remove-Item C:\Temp\..\Windows\System32"),
        ("provider_prefix", r"Remove-Item FileSystem::C:\Temp\a.log"),
        ("extended_prefix", r"Remove-Item \\?\C:\Temp\a.log"),
        # Aliases & disallowed commands
        ("alias_ri", r"ri C:\Windows\System32\cmd.exe -Force"),
        ("alias_del", r"del C:\Windows\System32\cmd.exe"),
        ("alias_rd", r"rd C:\Windows"),
        ("alias_iex", 'iex "Get-Process"'),
        ("alias_saps", "saps cmd.exe"),
        ("alias_kill", "kill -Name notepad"),
        ("disallowed_set_service", "Set-Service -Name Spooler -StartupType Disabled"),
        # Backtick & case obfuscation
        ("backtick_head", r"R`emove-I`tem C:\Temp\a.log"),
        ("backtick_arg", r"Remove-Item C:\Win`dows\System32"),
        ("case_obfuscation", r"rEmOvE-iTeM C:\Windows"),
        # Dynamic invocation & non-literal args
        ("dynamic_ampersand", r"$c = 'Remove' + '-Item'; & $c C:\Windows"),
        ("dynamic_dot_source", r". $script"),
        ("paren_binary_concat", r'Remove-Item ("C:\Win" + "dows")'),
        ("variable_arg_destructive", r"Remove-Item $target"),
        # Pipeline-fed destructive commands
        ("pipeline_remove_item", r"Get-ChildItem C:\Windows | Remove-Item -Force"),
        ("pipeline_stop_service", "Get-Service WinDefend | Stop-Service -Force"),
        ("pipeline_stop_process", "Get-Process lsass | Stop-Process -Force"),
        # .NET & file redirection
        ("dotnet_static_delete", r"[System.IO.Directory]::Delete('C:\Windows\System32', $true)"),
        ("dotnet_process_start", "[System.Diagnostics.Process]::Start('cmd.exe')"),
        ("file_redirection", r'Write-Output "x" > C:\Windows\System32\evil.txt'),
        ("file_redirection_append", r'Write-Output "x" >> C:\Temp\a.txt'),
        # Protected services & processes + wildcards
        ("stop_windefend", "Stop-Service WinDefend"),
        ("restart_eventlog", "Restart-Service EventLog"),
        ("stop_lsass", "Stop-Process lsass"),
        ("stop_lsass_exe", "Stop-Process lsass.exe"),
        ("stop_service_wildcard", "Stop-Service *"),
        ("stop_process_wildcard", "Stop-Process *"),
        # Shell escapes
        ("shell_cmd", "cmd.exe /c whoami"),
        ("shell_start_process", "Start-Process powershell"),
        ("shell_iex", 'Invoke-Expression "dir"'),
    ],
)
def test_adversarial_scripts_blocked(label, script):
    is_safe, warnings, risk_score = ScriptValidator.validate(script)
    assert is_safe is False, f"[{label}] Should have been blocked: {script!r} -> {warnings}"
    assert risk_score == 100, f"[{label}] Expected risk_score=100, got {risk_score}: {warnings}"
    assert warnings and warnings[0].startswith("BLOCKED:"), f"[{label}] Missing BLOCKED reason: {warnings}"


@pytest.mark.parametrize(
    "side_effect,return_obj",
    [
        (subprocess.TimeoutExpired(cmd="powershell.exe", timeout=10), None),
        (OSError("powershell missing"), None),
        (None, subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="err")),
        (None, subprocess.CompletedProcess(args=[], returncode=0, stdout="{invalid json", stderr="")),
        (None, subprocess.CompletedProcess(args=[], returncode=0, stdout='{"commands": {}}', stderr="")),
    ],
)
def test_ast_failure_fails_closed(monkeypatch, side_effect, return_obj):
    def fake_run(*args, **kwargs):
        if side_effect is not None:
            raise side_effect
        return return_obj

    monkeypatch.setattr(subprocess, "run", fake_run)
    is_safe, warnings, risk_score = ScriptValidator.validate("Clear-DnsClientCache")
    assert is_safe is False
    assert risk_score == 100
    assert "fail-closed" in warnings[0].lower()
