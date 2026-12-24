"""Single batched PowerShell 5.1 UTF-8 JSON telemetry collector.

Enforces BOM-free UTF-8 output, ``$ProgressPreference = 'SilentlyContinue'``,
locale-independent ``NoMatchingEventsFound`` handling (returning ``[]``),
separate Level 1 (Critical) vs Level 2 (Error) Event Log queries over 72 h,
ISO-8601 UTC timestamps, and cancellable execution via
``run_cancellable_subprocess``.
"""

import json
import re
from typing import Any, Dict, List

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
_PERCENT_RE = re.compile(r"(\d{1,3})\s*%")


def _extract_wifi_signal_percent(raw_text: str) -> List[int]:
    """Parse Wi-Fi signal percentages locale-independently."""
    return [int(m.group(1)) for m in _PERCENT_RE.finditer(raw_text or "")]


def build_ps_batch_script(scan_mode: str = "complete") -> str:
    """Build the single PowerShell 5.1 telemetry script for ``scan_mode``."""
    mode = scan_mode.lower().strip()
    include_hardware = mode == "complete"

    hardware_block = ""
    if include_hardware:
        hardware_block = r"""
$result['physical_disks'] = Invoke-SafeSection {
    @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            FriendlyName      = [string]$_.FriendlyName
            MediaType         = [string]$_.MediaType.ToString()
            HealthStatus      = [string]$_.HealthStatus.ToString()
            OperationalStatus = [string]$_.OperationalStatus.ToString()
            Size              = [int64]$_.Size
        }
    })
}

$result['gpu'] = Invoke-SafeSection {
    @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            Name           = [string]$_.Name
            DriverVersion  = [string]$_.DriverVersion
            VideoProcessor = [string]$_.VideoProcessor
            AdapterRAM     = if ($null -ne $_.AdapterRAM) { [int64]$_.AdapterRAM } else { $null }
        }
    })
}
"""

    return rf"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Invoke-SafeSection([scriptblock]$Block) {{
    try {{
        return (& $Block)
    }} catch {{
        return [ordered]@{{ _error = [string]$_.Exception.Message }}
    }}
}}

function Get-RecentEvents([string]$LogName, [int]$Level, [int]$MaxEvents = 25) {{
    $cutoff = (Get-Date).AddHours(-72)
    try {{
        $events = @(Get-WinEvent -FilterHashtable @{{
            LogName   = $LogName
            Level     = $Level
            StartTime = $cutoff
        }} -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {{
            $msg = if ($null -ne $_.Message) {{ [string]$_.Message }} else {{ '' }}
            if ($msg.Length -gt 500) {{ $msg = $msg.Substring(0, 500) }}
            [ordered]@{{
                TimeCreated  = $_.TimeCreated.ToUniversalTime().ToString('o')
                Level        = [int]$_.Level
                Id           = [int]$_.Id
                ProviderName = [string]$_.ProviderName
                Message      = $msg
            }}
        }})
        return $events
    }} catch {{
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {{
            return @()
        }}
        return [ordered]@{{ _error = [string]$_.Exception.Message }}
    }}
}}

$result = [ordered]@{{}}

$result['defender'] = Invoke-SafeSection {{
    $mp = Get-MpComputerStatus -ErrorAction Stop
    [ordered]@{{
        AntivirusEnabled            = [bool]$mp.AntivirusEnabled
        RealTimeProtectionEnabled   = [bool]$mp.RealTimeProtectionEnabled
        DefenderSignaturesOutOfDate = [bool]$mp.DefenderSignaturesOutOfDate
    }}
}}

$result['firewall'] = Invoke-SafeSection {{
    @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {{
        [ordered]@{{
            Name    = [string]$_.Name
            Enabled = [bool]$_.Enabled
        }}
    }})
}}

$result['hotfixes'] = Invoke-SafeSection {{
    @(Get-HotFix -ErrorAction Stop | Sort-Object -Property InstalledOn -Descending | Select-Object -First 5 | ForEach-Object {{
        $installed = if ($null -ne $_.InstalledOn) {{ $_.InstalledOn.ToUniversalTime().ToString('o') }} else {{ $null }}
        [ordered]@{{
            HotFixID    = [string]$_.HotFixID
            InstalledOn = $installed
        }}
    }})
}}

$result['failed_services'] = Invoke-SafeSection {{
    @(Get-Service -ErrorAction Stop | Where-Object {{ $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }} | ForEach-Object {{
        [ordered]@{{
            Name        = [string]$_.Name
            DisplayName = [string]$_.DisplayName
            Status      = [string]$_.Status.ToString()
        }}
    }})
}}

$result['wifi_raw'] = Invoke-SafeSection {{
    $out = (netsh wlan show interfaces 2>&1) | Out-String
    $out.Trim()
}}

$result['bluetooth'] = Invoke-SafeSection {{
    @(Get-PnpDevice -Class Bluetooth -ErrorAction Stop | Sort-Object Status | ForEach-Object {{
        [ordered]@{{
            FriendlyName = [string]$_.FriendlyName
            Status       = [string]$_.Status.ToString()
            Class        = [string]$_.Class
        }}
    }})
}}

$result['battery'] = Invoke-SafeSection {{
    @(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop | ForEach-Object {{
        [ordered]@{{
            EstimatedChargeRemaining = if ($null -ne $_.EstimatedChargeRemaining) {{ [int]$_.EstimatedChargeRemaining }} else {{ $null }}
            BatteryStatus            = if ($null -ne $_.BatteryStatus) {{ [int]$_.BatteryStatus }} else {{ $null }}
        }}
    }})
}}

$result['events_critical_72h'] = [ordered]@{{
    system      = @(Get-RecentEvents -LogName 'System' -Level 1 -MaxEvents 25)
    application = @(Get-RecentEvents -LogName 'Application' -Level 1 -MaxEvents 25)
}}

$result['events_error_72h'] = [ordered]@{{
    system      = @(Get-RecentEvents -LogName 'System' -Level 2 -MaxEvents 25)
    application = @(Get-RecentEvents -LogName 'Application' -Level 2 -MaxEvents 25)
}}
{hardware_block}
$json = ConvertTo-Json -InputObject $result -Depth 5 -Compress
[Console]::Out.Write($json)
"""


def _normalize_event_section(section: Any) -> Any:
    """Unwrap PS ``@( @{ _error = ... } )`` arrays back to an error dict."""
    if isinstance(section, list) and len(section) == 1 and isinstance(section[0], dict) and "_error" in section[0]:
        return section[0]
    if section is None:
        return []
    return section


def collect_ps_batch(scan_mode: str = "complete", timeout_s: float = 15.0) -> Dict[str, Any]:
    """Run the single batched PowerShell 5.1 collector and return parsed JSON."""
    script = build_ps_batch_script(scan_mode=scan_mode)
    proc_result = run_cancellable_subprocess(
        _PS_CMD,
        timeout_s=timeout_s,
        encoding="utf-8-sig",
        errors="replace",
        stdin_text=script,
    )

    if proc_result.timed_out:
        return {"_batch_error": f"PowerShell batch timed out after {timeout_s}s"}

    raw_stdout = proc_result.stdout.lstrip("\ufeff").strip()
    if not raw_stdout:
        detail = proc_result.stderr.strip() or f"exit code {proc_result.returncode}"
        return {"_batch_error": f"PowerShell batch produced no output: {detail}"}

    try:
        payload = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        return {"_batch_error": f"PowerShell batch returned invalid JSON: {exc}"}

    if not isinstance(payload, dict):
        return {"_batch_error": "PowerShell batch JSON root was not an object"}

    # Normalize event log error dicts wrapped in @(...)
    for key in ("events_critical_72h", "events_error_72h"):
        group = payload.get(key)
        if isinstance(group, dict):
            for log_name in ("system", "application"):
                if log_name in group:
                    group[log_name] = _normalize_event_section(group[log_name])

    # Parse locale-independent Wi-Fi signal percentages from netsh output
    wifi_raw = payload.pop("wifi_raw", None)
    if isinstance(wifi_raw, dict) and "_error" in wifi_raw:
        payload["wifi"] = wifi_raw
    elif isinstance(wifi_raw, str):
        payload["wifi"] = {
            "signal_percents": _extract_wifi_signal_percent(wifi_raw),
            "raw": wifi_raw[:1000],
        }
    else:
        payload["wifi"] = {"signal_percents": [], "raw": ""}

    return payload
