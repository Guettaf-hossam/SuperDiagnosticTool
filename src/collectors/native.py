"""Zero-subprocess native Python telemetry collectors (psutil, winreg, socket).

Explicitly never collects ``cmdline`` / ``Win32_Process.CommandLine``.
"""

from datetime import datetime, timezone
import logging
import os
import platform
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_TCP_PROBE_TARGETS: Tuple[Tuple[str, int], ...] = (
    ("8.8.8.8", 53),
    ("1.1.1.1", 53),
)
_DNS_PROBE_HOST = "dns.google"
_DNS_PROBE_PORT = 443
_PROBE_TIMEOUT_S = 3.0
_SUSPICIOUS_MEM_THRESHOLD_BYTES = 100 * 1024 * 1024
_PROCESS_WHITELIST = frozenset({
    "Antigravity.exe",
    "SuperDiagnosticTool.exe",
    "super_diagnose_v2.exe",
    "python.exe",
    "git.exe",
    "GitHubDesktop.exe",
    "ssh-agent.exe",
})


def prime_cpu_sampling() -> Dict[str, Any]:
    """Prime overall and per-process CPU counters for delta reads.

    Never reads ``cmdline`` on any process object.
    """
    sample: Dict[str, Any] = {
        "timestamp": time.monotonic(),
        "overall_percent": 0.0,
        "procs": {},
    }
    try:
        psutil.cpu_percent(interval=None)
        sample["overall_percent"] = float(psutil.cpu_percent(interval=0.5))
    except (psutil.Error, OSError) as exc:
        logger.debug("CPU prime failed: %s", exc)

    procs: Dict[int, psutil.Process] = {}
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                proc.cpu_percent(interval=None)
                procs[proc.pid] = proc
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except (psutil.Error, OSError) as exc:
        logger.debug("Process CPU prime failed: %s", exc)

    sample["procs"] = procs
    return sample


def finish_cpu_sampling(start_sample: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Complete CPU sampling and return start/end overall percent and top 5 CPU."""
    if start_sample is None:
        start_sample = prime_cpu_sampling()

    end_overall = 0.0
    try:
        end_overall = float(psutil.cpu_percent(interval=None))
        if end_overall == 0.0:
            end_overall = float(psutil.cpu_percent(interval=0.5))
    except (psutil.Error, OSError) as exc:
        logger.debug("CPU end read failed: %s", exc)

    cpu_items: List[Dict[str, Any]] = []
    primed_procs: Dict[int, psutil.Process] = start_sample.get("procs") or {}
    for pid, proc in primed_procs.items():
        try:
            pct = float(proc.cpu_percent(interval=None))
            name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        if pid == 0 or name.lower() == "system idle process":
            continue
        cpu_items.append({"pid": pid, "name": name, "cpu_percent": round(pct, 1)})

    cpu_items.sort(key=lambda item: item["cpu_percent"], reverse=True)

    physical = psutil.cpu_count(logical=False)
    logical = psutil.cpu_count(logical=True)
    freq_info: Optional[Dict[str, float]] = None
    try:
        freq = psutil.cpu_freq()
        if freq is not None:
            freq_info = {
                "current_mhz": round(freq.current, 1),
                "min_mhz": round(freq.min, 1),
                "max_mhz": round(freq.max, 1),
            }
    except (psutil.Error, OSError, NotImplementedError) as exc:
        logger.debug("cpu_freq unavailable: %s", exc)

    return {
        "overall_percent_start": round(float(start_sample.get("overall_percent", 0.0)), 1),
        "overall_percent_end": round(end_overall, 1),
        "physical_cores": physical,
        "logical_cores": logical,
        "frequency": freq_info,
        "top_cpu_processes": cpu_items[:5],
    }


def _collect_system_info() -> Dict[str, Any]:
    boot_iso = None
    try:
        boot_iso = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat()
    except (OSError, ValueError) as exc:
        logger.debug("boot_time unavailable: %s", exc)
    return {
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "machine": platform.machine(),
        "boot_time_utc": boot_iso,
        "hostname": socket.gethostname(),
    }


def _collect_memory_and_processes() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    mem_data: Dict[str, Any] = {}
    try:
        vm = psutil.virtual_memory()
        mem_data.update({
            "total_gib": round(vm.total / (1024 ** 3), 2),
            "available_gib": round(vm.available / (1024 ** 3), 2),
            "used_gib": round(vm.used / (1024 ** 3), 2),
            "percent": round(float(vm.percent), 1),
        })
    except (psutil.Error, OSError) as exc:
        mem_data["_error"] = str(exc)

    try:
        swap = psutil.swap_memory()
        mem_data["swap_used_gib"] = round(swap.used / (1024 ** 3), 2)
        mem_data["swap_percent"] = round(float(swap.percent), 1)
    except (psutil.Error, OSError) as exc:
        logger.debug("swap_memory unavailable: %s", exc)

    ram_items: List[Dict[str, Any]] = []
    suspicious: List[Dict[str, Any]] = []
    try:
        for proc in psutil.process_iter(["pid", "name", "exe", "memory_info"]):
            info = proc.info
            name = info.get("name") or ""
            exe_path = info.get("exe") or ""
            mem_info = info.get("memory_info")
            rss = int(getattr(mem_info, "rss", 0) or 0)
            rss_mib = round(rss / (1024 ** 2), 2)
            ram_items.append({
                "pid": info.get("pid", 0),
                "name": name,
                "memory_mib": rss_mib,
            })

            if name in _PROCESS_WHITELIST:
                continue
            is_user_path = ("\\users\\" in exe_path.lower()) and ("\\windows\\" not in exe_path.lower())
            if rss > _SUSPICIOUS_MEM_THRESHOLD_BYTES or is_user_path:
                suspicious.append({
                    "pid": info.get("pid", 0),
                    "name": name,
                    "exe": exe_path,
                    "memory_mib": rss_mib,
                })
    except (psutil.Error, OSError) as exc:
        logger.debug("process_iter failed: %s", exc)

    ram_items.sort(key=lambda item: item["memory_mib"], reverse=True)
    suspicious.sort(key=lambda item: item["memory_mib"], reverse=True)
    mem_data["top_ram_processes"] = ram_items[:5]
    return mem_data, suspicious[:30]


def _collect_disks() -> List[Dict[str, Any]]:
    disks: List[Dict[str, Any]] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except (psutil.Error, OSError) as exc:
        logger.debug("disk_partitions failed: %s", exc)
        return disks

    for part in partitions:
        if "cdrom" in (part.opts or "").lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (OSError, PermissionError) as exc:
            logger.debug("disk_usage failed for %s: %s", part.mountpoint, exc)
            continue
        total_gib = usage.total / (1024 ** 3)
        free_gib = usage.free / (1024 ** 3)
        free_pct = (usage.free / usage.total * 100.0) if usage.total > 0 else 0.0
        disks.append({
            "device": part.device,
            "mountpoint": part.mountpoint,
            "fstype": part.fstype,
            "total_gib": round(total_gib, 2),
            "free_gib": round(free_gib, 2),
            "free_percent": round(free_pct, 1),
            "used_percent": round(float(usage.percent), 1),
        })
    return disks


def _collect_startup_apps() -> List[Dict[str, str]]:
    if winreg is None:
        return []

    entries: List[Dict[str, str]] = []
    key_specs = (
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    )
    for root, hive_name, subkey in key_specs:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    entries.append({
                        "name": str(name),
                        "command": str(value),
                        "location": f"{hive_name}\\{subkey}",
                    })
                    index += 1
        except FileNotFoundError:
            continue
        except OSError as exc:
            logger.debug("winreg read failed for %s\\%s: %s", hive_name, subkey, exc)
    return entries


def _reg_key_exists(root: Any, subkey: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ):
            return True
    except FileNotFoundError:
        return False
    except OSError as exc:
        logger.debug("winreg key check failed for %s: %s", subkey, exc)
        return False


def _collect_pending_reboot() -> Dict[str, Any]:
    if winreg is None:
        return {
            "cbs_reboot_pending": False,
            "wu_reboot_required": False,
            "pending_file_rename_operations": [],
        }

    cbs_pending = _reg_key_exists(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    )
    wu_required = _reg_key_exists(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    )
    pending_renames: List[str] = []
    sm_subkey = r"SYSTEM\CurrentControlSet\Control\Session Manager"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sm_subkey, 0, winreg.KEY_READ) as key:
            raw_val, _ = winreg.QueryValueEx(key, "PendingFileRenameOperations")
            if isinstance(raw_val, list):
                pending_renames = [str(item).strip() for item in raw_val if str(item).strip()]
            elif isinstance(raw_val, str) and raw_val.strip():
                pending_renames = [raw_val.strip()]
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.debug("PendingFileRenameOperations check failed: %s", exc)

    return {
        "cbs_reboot_pending": cbs_pending,
        "wu_reboot_required": wu_required,
        "pending_file_rename_operations": pending_renames[:20],
    }


def _collect_network_probes() -> Dict[str, Any]:
    dns_resolved = False
    dns_error: Optional[str] = None
    prev_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_PROBE_TIMEOUT_S)
        results = socket.getaddrinfo(_DNS_PROBE_HOST, _DNS_PROBE_PORT)
        dns_resolved = bool(results)
    except OSError as exc:
        dns_error = str(exc)
    finally:
        socket.setdefaulttimeout(prev_timeout)

    tcp_probes: Dict[str, Dict[str, Any]] = {}
    for host, port in _TCP_PROBE_TARGETS:
        label = f"{host}:{port}"
        try:
            with socket.create_connection((host, port), timeout=_PROBE_TIMEOUT_S):
                tcp_probes[label] = {"reachable": True, "error": None}
        except OSError as exc:
            tcp_probes[label] = {"reachable": False, "error": str(exc)}

    return {
        "dns_probe_host": _DNS_PROBE_HOST,
        "dns_resolved": dns_resolved,
        "dns_error": dns_error,
        "tcp_probes": tcp_probes,
    }


def collect_native_telemetry(cpu_start_sample: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Collect all zero-subprocess native telemetry."""
    if cpu_start_sample is None:
        cpu_start_sample = prime_cpu_sampling()

    system_info = _collect_system_info()
    memory_info, suspicious_processes = _collect_memory_and_processes()
    disks = _collect_disks()
    startup_apps = _collect_startup_apps()
    pending_reboot = _collect_pending_reboot()
    network = _collect_network_probes()
    cpu_info = finish_cpu_sampling(cpu_start_sample)

    return {
        "system": system_info,
        "cpu": cpu_info,
        "memory": memory_info,
        "disks": disks,
        "suspicious_processes": suspicious_processes,
        "startup_apps": startup_apps,
        "pending_reboot": pending_reboot,
        "network": network,
        "active_userprofile": os.environ.get("USERPROFILE", ""),
    }
