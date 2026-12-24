"""Multi-level PowerShell script validation and critical-path interception."""

import json
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple


class CriticalPathInterceptor:
    """Zero-trust gate for Registry and System32 modifications.

    Scans a PowerShell script for any operation that touches the Windows
    Registry or system-critical filesystem paths. Detection halts the
    pipeline immediately with no in-app override.
    """

    CRITICAL_PATTERNS: List[Dict[str, str]] = [
        {"pattern": r"HKLM\\", "label": "HKEY_LOCAL_MACHINE registry access"},
        {"pattern": r"HKCU\\", "label": "HKEY_CURRENT_USER registry access"},
        {"pattern": r"reg\s+(add|delete)", "label": "Registry key modification via reg.exe"},
        {"pattern": r"Set-ItemProperty.*Registry", "label": "Registry property modification"},
        {"pattern": r"Remove-ItemProperty.*Registry", "label": "Registry property removal"},
        {"pattern": r"C:\\Windows\\System32", "label": "System32 directory access"},
        {"pattern": r"\$env:SystemRoot", "label": "SystemRoot environment variable reference"},
    ]

    @classmethod
    def intercept(cls, script: str) -> Tuple[bool, List[str]]:
        """Scan a script for critical-path operations.

        Args:
            script: The PowerShell script content to analyse.

        Returns:
            A tuple of (is_blocked, list_of_reasons). If is_blocked is
            True, execution must halt with no in-app override.
        """
        violations: List[str] = []

        for entry in cls.CRITICAL_PATTERNS:
            matches = re.findall(entry["pattern"], script, re.IGNORECASE)
            if matches:
                violations.append(
                    f"{entry['label']} (detected {len(matches)} occurrence(s))"
                )

        return (len(violations) > 0, violations)


class ScriptValidator:
    """Fail-closed PowerShell script validator backed by in-memory AST inspection."""

    _STATIC_AST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$reader = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false))
$code = $reader.ReadToEnd()

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$parseErrors)

$errList = @()
if ($null -ne $parseErrors) {
    foreach ($e in $parseErrors) {
        if ($null -ne $e) {
            $errList += [string]$e.Message
        }
    }
}

$dotnetNodes = $ast.FindAll({
    param($n)
    ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -or
    ($n -is [System.Management.Automation.Language.TypeExpressionAst])
}, $true)
$dotnetList = @()
foreach ($n in $dotnetNodes) {
    if ($null -ne $n) {
        $dotnetList += [string]$n.Extent.Text
    }
}

$redirNodes = $ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.FileRedirectionAst]
}, $true)
$redirList = @()
foreach ($n in $redirNodes) {
    if ($null -ne $n) {
        $redirList += [string]$n.Extent.Text
    }
}

$assignNodes = $ast.FindAll({
    param($n)
    ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -and
    ($n.Left -is [System.Management.Automation.Language.VariableExpressionAst]) -and
    $n.Left.VariablePath.IsDriveQualified
}, $true)
$assignList = @()
foreach ($n in $assignNodes) {
    if ($null -ne $n) {
        $assignList += [string]$n.Extent.Text
    }
}

$cmdNodes = $ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.CommandAst]
}, $true)
$cmdList = @()
$bt = [char]96
foreach ($c in $cmdNodes) {
    if ($null -eq $c) { continue }
    $cmdName = $c.GetCommandName()
    $rawHead = ''
    if ($c.CommandElements.Count -gt 0) {
        $rawHead = [string]$c.CommandElements[0].Extent.Text
    }
    $isPiped = ($c.Parent -is [System.Management.Automation.Language.PipelineAst]) -and ($c.Parent.PipelineElements[0] -ne $c)
    $hasDynamic = $false
    $hasBacktick = $false
    $argLiterals = @()
    for ($i = 1; $i -lt $c.CommandElements.Count; $i++) {
        $el = $c.CommandElements[$i]
        if ($null -ne $el -and $el.Extent.Text.Contains($bt)) {
            $hasBacktick = $true
        }
        if ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $argLiterals += [string]$el.Value
        } elseif ($el -is [System.Management.Automation.Language.ConstantExpressionAst]) {
            $argLiterals += [string]$el.Value
        } elseif ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
            if ($null -ne $el.Argument) {
                if ($el.Argument.Extent.Text.Contains($bt)) {
                    $hasBacktick = $true
                }
                if ($el.Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $argLiterals += [string]$el.Argument.Value
                } elseif ($el.Argument -is [System.Management.Automation.Language.ConstantExpressionAst]) {
                    $argLiterals += [string]$el.Argument.Value
                } else {
                    $hasDynamic = $true
                }
            }
        } else {
            $hasDynamic = $true
        }
    }
    $cmdList += [ordered]@{
        name = if ($null -ne $cmdName) { [string]$cmdName } else { $null }
        raw_head = $rawHead
        invocation_op = [string]$c.InvocationOperator.ToString()
        raw_text = [string]$c.Extent.Text
        is_piped_target = [bool]$isPiped
        has_dynamic_args = [bool]$hasDynamic
        arg_literals = @($argLiterals | Where-Object { $null -ne $_ })
        has_backtick_in_args = [bool]$hasBacktick
    }
}

$result = [ordered]@{
    parse_errors = @($errList | Where-Object { $null -ne $_ })
    dotnet_calls = @($dotnetList | Where-Object { $null -ne $_ })
    file_redirections = @($redirList | Where-Object { $null -ne $_ })
    drive_qualified_assignments = @($assignList | Where-Object { $null -ne $_ })
    commands = @($cmdList | Where-Object { $null -ne $_ })
}
$result | ConvertTo-Json -Depth 5 -Compress
"""

    ALLOWED_COMMANDS = frozenset({
        "get-service", "stop-service", "start-service", "restart-service",
        "get-process", "stop-process",
        "clear-dnsclientcache", "ipconfig", "netsh",
        "sfc", "dism", "chkdsk",
        "optimize-volume", "clear-recyclebin",
        "write-host", "write-output", "write-error",
        "write-warning", "write-verbose",
        "out-null", "out-host",
        "get-item", "get-itemproperty",
        "set-itemproperty", "remove-itemproperty",
        "test-path", "get-content", "set-content", "clear-content",
        "get-childitem", "remove-item", "join-path",
        "get-wmiobject", "get-ciminstance",
        "get-volume", "get-physicaldisk",
        "start-sleep", "wait-process",
        "where-object", "foreach-object",
        "select-object", "measure-object",
    })

    DESTRUCTIVE_COMMANDS = frozenset({
        "remove-item",
        "set-itemproperty",
        "remove-itemproperty",
        "set-content",
        "clear-content",
        "stop-process",
        "stop-service",
        "restart-service",
    })

    TARGETED_SERVICE_PROCESS_COMMANDS = frozenset({
        "stop-service",
        "restart-service",
        "stop-process",
    })

    PROTECTED_PATH_TOKENS = (
        "c:\\windows",
        "c:\\program files",
        "c:\\programdata",
        "system32",
        "syswow64",
        "hklm",
        "hkcu",
        "registry::",
        "filesystem::",
        "\\\\?\\",
    )

    BARE_ROOT_DRIVE_RE = re.compile(r"^[a-z]:\\?\*?$", re.IGNORECASE)
    PATH_TRAVERSAL_RE = re.compile(r"(^|\\)\.\.(\\|$)")
    REMOVE_ITEM_RELATIVE_ROOTS = frozenset({"*", ".\\*", ".", "\\"})

    PROTECTED_SERVICES_PROCESSES = frozenset({
        "windefend",
        "mpssvc",
        "eventlog",
        "securityhealthservice",
        "wscsvc",
        "bfe",
        "rpcss",
        "lsass",
        "csrss",
        "wininit",
    })

    BLACKLIST = [
        r'format\s+[a-z]:\s*$',
        r'del\s+/f\s+/s\s+/q\s+[a-z]:\\',
        r'rmdir\s+/s\s+/q\s+[a-z]:\\',
        r'reg\s+delete\s+HKLM\\SYSTEM',
        r'reg\s+delete\s+HKLM\\SOFTWARE\\Microsoft\\Windows',
        r'Remove-Item.*-Recurse.*C:\\Windows',
        r'Remove-Item.*-Recurse.*C:\\Program Files',
        r'Stop-Computer\s*$',
        r'Restart-Computer\s*$',
        r'Remove-Item.*\$env:SystemRoot',
        r'Format-Volume',
        r'Clear-Disk',
        r'Initialize-Disk.*-PartitionStyle',
    ]

    RISKY_PATTERNS = {
        r'Remove-Item(?!Property)': 4,
        r'Delete': 4,
        r'Disable-\w+': 3,
        r'Stop-Service': 2,
        r'Set-ItemProperty.*HKLM': 5,
        r'Set-ItemProperty.*HKCU': 3,
        r'reg\s+add': 4,
        r'reg\s+delete': 6,
        r'Remove-ItemProperty': 4,
        r'netsh.*firewall': 5,
        r'netsh.*advfirewall': 5,
        r'Set-ExecutionPolicy': 6,
        r'Start-Process': 3,
        r'-Force': 2,
        r'-Recurse': 3,
    }

    SUSPICIOUS_PATTERNS = [
        r'Invoke-WebRequest.*\|.*Invoke-Expression',
        r'IEX.*\(',
        r'powershell.*-enc',
        r'FromBase64String',
        r'DownloadString',
        r'DownloadFile',
        r'Start-BitsTransfer',
        r'System\.Net\.WebClient',
        r'Invoke-Expression',
        r'Invoke-Command',
        r'\bri\b\s+.*(C:\\|HKLM|HKCU)',
        r'\brd\b\s+/s',
        r'\bkill\b\s+-[Ff]',
        r'["\'][A-Za-z]+["\']\s*\+\s*["\'][a-z-]+["\']',
        r'[A-Za-z]+`[A-Za-z]+',
    ]

    _REQUIRED_AST_LIST_KEYS = (
        "parse_errors",
        "dotnet_calls",
        "file_redirections",
        "drive_qualified_assignments",
        "commands",
    )

    @classmethod
    def _inspect_ast(cls, script: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Parse and inspect a PowerShell script in-memory over UTF-8 stdin."""
        try:
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    cls._STATIC_AST_SCRIPT,
                ],
                input=script,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="strict",
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError, ValueError):
            return None, "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"

        if result.returncode != 0 or not result.stdout.strip():
            return None, "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"

        try:
            parsed = json.loads(result.stdout.strip())
        except json.JSONDecodeError:
            return None, "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"

        if not isinstance(parsed, dict):
            return None, "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"

        for key in cls._REQUIRED_AST_LIST_KEYS:
            if key not in parsed or not isinstance(parsed[key], list):
                return None, "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"

        return parsed, None

    @staticmethod
    def _normalize_literal(value: str) -> str:
        """Strip whitespace/quotes and normalize forward slashes to backslashes."""
        return value.strip().strip('"').strip("'").replace("/", "\\")

    @classmethod
    def validate(cls, script: str) -> Tuple[bool, List[str], int]:
        """Validate PowerShell script with fail-closed AST checks.

        Args:
            script: PowerShell script content.

        Returns:
            Tuple of (is_safe, warnings, risk_score).
        """
        # Rule 1: Empty / whitespace script
        if not script or not script.strip():
            return False, ["BLOCKED: Empty script"], 100

        # Rule 2: AST subprocess failure or syntax errors (fail-closed, no regex fallback)
        ast_data, ast_err = cls._inspect_ast(script)
        if ast_err or ast_data is None:
            return False, [ast_err or "BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"], 100

        parse_errors = ast_data["parse_errors"]
        if len(parse_errors) > 0:
            first_err = str(parse_errors[0])
            return False, [f"BLOCKED: PowerShell syntax error(s) detected via AST: {first_err}"], 100

        # Rule 3: .NET calls, file redirections, and drive-qualified assignments
        if len(ast_data["dotnet_calls"]) > 0:
            return False, ["BLOCKED: .NET type or method invocation detected via AST"], 100

        if len(ast_data["file_redirections"]) > 0:
            return False, ["BLOCKED: File redirection operator detected via AST"], 100

        if len(ast_data["drive_qualified_assignments"]) > 0:
            return False, ["BLOCKED: Drive-qualified variable assignment detected via AST"], 100

        # Rule 4: Zero-command scripts
        commands = ast_data["commands"]
        if len(commands) == 0:
            return False, ["BLOCKED: Script contains no allowlisted commands"], 100

        for cmd in commands:
            if not isinstance(cmd, dict):
                return False, ["BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"], 100

            name = cmd.get("name")
            raw_head = str(cmd.get("raw_head") or "")
            invocation_op = str(cmd.get("invocation_op") or "")
            is_piped_target = bool(cmd.get("is_piped_target"))
            has_dynamic_args = bool(cmd.get("has_dynamic_args"))
            has_backtick_in_args = bool(cmd.get("has_backtick_in_args"))
            arg_literals = cmd.get("arg_literals")

            if not isinstance(arg_literals, list):
                return False, ["BLOCKED: PowerShell AST inspection failed or timed out (fail-closed)"], 100

            # Rule 5: Dynamic / obfuscated command invocation
            if not name or invocation_op in ("Ampersand", "Dot"):
                return False, ["BLOCKED: Dynamic invocation detected via AST"], 100

            if "`" in raw_head:
                return False, ["BLOCKED: Backtick-obfuscated command detected via AST"], 100

            # Rule 6: Case-insensitive explicit allowlist (zero aliases, zero shell escapes)
            cmd_lower = name.lower()
            if cmd_lower not in cls.ALLOWED_COMMANDS:
                return False, [f"BLOCKED: Non-allowlisted command or alias detected: {name}"], 100

            # Rule 7: Destructive-command checks (arg-order independent)
            if cmd_lower in cls.DESTRUCTIVE_COMMANDS:
                if is_piped_target:
                    return False, ["BLOCKED: Pipeline input to destructive command is not permitted"], 100

                if has_dynamic_args:
                    return False, ["BLOCKED: Destructive command uses non-literal/dynamic arguments"], 100

                if has_backtick_in_args:
                    return False, ["BLOCKED: Backtick obfuscation detected in destructive command arguments"], 100

                for raw_lit in arg_literals:
                    norm = cls._normalize_literal(str(raw_lit))
                    norm_lower = norm.lower()

                    if cls.PATH_TRAVERSAL_RE.search(norm):
                        return False, ["BLOCKED: Path traversal ('..') detected in destructive command arguments"], 100

                    for token in cls.PROTECTED_PATH_TOKENS:
                        if token in norm_lower:
                            return False, [f"BLOCKED: Protected path or provider prefix detected: {token}"], 100

                    if cls.BARE_ROOT_DRIVE_RE.fullmatch(norm):
                        return False, [f"BLOCKED: Bare root drive target detected: {norm}"], 100

                    if cmd_lower == "remove-item" and norm in cls.REMOVE_ITEM_RELATIVE_ROOTS:
                        return False, ["BLOCKED: Relative wildcard or root target on Remove-Item"], 100

                    if cmd_lower in cls.TARGETED_SERVICE_PROCESS_COMMANDS:
                        if "*" in norm or "?" in norm:
                            return False, [f"BLOCKED: Wildcard target not permitted for {name}"], 100
                        svc_key = norm_lower[:-4] if norm_lower.endswith(".exe") else norm_lower
                        if svc_key in cls.PROTECTED_SERVICES_PROCESSES:
                            return False, [f"BLOCKED: Protected Windows service/process target detected: {raw_lit}"], 100

        # Rule 8: Secondary defense-in-depth scoring
        warnings: List[str] = []
        risk_score = 0

        for pattern in cls.BLACKLIST:
            matches = re.findall(pattern, script, re.IGNORECASE | re.MULTILINE)
            if matches:
                return False, [f"BLOCKED: Dangerous pattern detected: {pattern}"], 100

        for pattern in cls.SUSPICIOUS_PATTERNS:
            matches = re.findall(pattern, script, re.IGNORECASE)
            if matches:
                warnings.append(f"SUSPICIOUS: Potentially malicious pattern: {pattern}")
                risk_score += 10

        for pattern, score in cls.RISKY_PATTERNS.items():
            matches = re.findall(pattern, script, re.IGNORECASE)
            if matches:
                count = len(matches)
                risk_score += score * count
                warnings.append(f"Risky pattern '{pattern}' found {count} time(s)")

        if len(script) > 10000:
            warnings.append("Script is very long (>10KB) - review carefully")
            risk_score += 5

        if script.count("\n") > 200:
            warnings.append("Script has many lines (>200) - review carefully")
            risk_score += 3

        is_safe = risk_score < 50
        return is_safe, warnings, risk_score

    @classmethod
    def get_risk_level(cls, risk_score: int) -> str:
        """Convert risk score to human-readable level.

        Args:
            risk_score: Numeric risk score.

        Returns:
            Risk level string.
        """
        if risk_score == 0:
            return "NONE"
        elif risk_score < 5:
            return "VERY LOW"
        elif risk_score < 10:
            return "LOW"
        elif risk_score < 20:
            return "MEDIUM"
        elif risk_score < 40:
            return "HIGH"
        return "CRITICAL"
