"""Pre-audited 8-action catalog and single-source allowlists for Track B."""

import os
import stat
import time
from typing import Any, Dict, Literal, Mapping, Tuple

import psutil

from .process import run_cancellable_subprocess
from .registry import ActionRegistry, ActionResult, ActionSpec, RiskTier

SimpleActionId = Literal[
    "flush_dns",
    "renew_dhcp_lease",
    "clear_temp_files",
    "run_sfc_scan",
    "run_dism_restorehealth",
    "reset_winsock",
    "reset_tcpip_stack",
]

AllowedService = Literal[
    "Spooler",
    "WSearch",
    "wuauserv",
    "bits",
    "Dhcp",
    "AudioSrv",
    "bthserv",
]

ALLOWED_SERVICES: Tuple[str, ...] = (
    "Spooler",
    "WSearch",
    "wuauserv",
    "bits",
    "Dhcp",
    "AudioSrv",
    "bthserv",
)
_ALLOWED_SERVICES_SET = frozenset(ALLOWED_SERVICES)
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _validate_no_params(params: Mapping[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
    if params:
        unexpected = ", ".join(sorted(str(k) for k in params.keys()))
        return False, f"Unexpected parameters: {unexpected}", {}
    return True, "ok", {}


def _validate_service_params(params: Mapping[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
    if set(params.keys()) != {"service_name"}:
        return False, "Expected exactly {'service_name'} parameter", {}
    svc = params.get("service_name")
    if not isinstance(svc, str) or svc not in _ALLOWED_SERVICES_SET:
        return False, f"Service {svc!r} is not in AllowedService allowlist", {}
    return True, "ok", {"service_name": svc}


def _is_reparse_or_link(path: str) -> bool:
    """Python 3.11.9-safe symlink/junction/reparse-point check (fail-closed)."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


def _is_within_root(real_root: str, candidate: str) -> bool:
    try:
        real_target = os.path.realpath(candidate)
        return os.path.commonpath(
            [os.path.normcase(real_root), os.path.normcase(real_target)]
        ) == os.path.normcase(real_root)
    except (ValueError, OSError):
        return False


def _validate_temp_root(raw_path: str) -> Tuple[bool, str]:
    """Validate that a candidate temp root is safe to traverse."""
    if not raw_path or not raw_path.strip():
        return False, "empty path"
    expanded = os.path.abspath(os.path.expandvars(raw_path.strip()))
    drive, tail = os.path.splitdrive(expanded)
    if not tail or tail in ("\\", "/"):
        return False, f"refusing drive root: {expanded}"

    norm = os.path.normcase(expanded).rstrip("\\/")
    win_root = os.path.normcase(os.environ.get("SystemRoot") or r"C:\Windows").rstrip("\\/")
    win_temp = os.path.join(win_root, "temp")
    if norm == win_root or (norm.startswith(win_root + os.sep) and norm != win_temp):
        return False, f"refusing protected Windows directory: {expanded}"

    if not os.path.isdir(expanded):
        return False, f"directory does not exist: {expanded}"
    if _is_reparse_or_link(expanded):
        return False, f"refusing reparse-point/symlink temp root: {expanded}"
    return True, os.path.realpath(expanded)


def _clear_temp_files_exec(_params: Mapping[str, Any]) -> ActionResult:
    start = time.monotonic()
    candidates = [
        os.environ.get("TEMP", ""),
        os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "Temp"),
    ]
    seen_roots = set()
    removed_files = 0
    removed_dirs = 0
    skipped = 0
    notes = []

    for raw in candidates:
        ok, resolved_or_reason = _validate_temp_root(raw)
        if not ok:
            notes.append(f"Skipped {raw!r}: {resolved_or_reason}")
            continue
        real_root = resolved_or_reason
        norm_root = os.path.normcase(real_root)
        if norm_root in seen_roots:
            continue
        seen_roots.add(norm_root)

        # Prune symlink/reparse directories IN-PLACE before descending.
        collected_dirs = []
        for dirpath, dirnames, filenames in os.walk(real_root, topdown=True, followlinks=False):
            safe_dirs = []
            for dname in dirnames:
                full_d = os.path.join(dirpath, dname)
                if _is_reparse_or_link(full_d) or not _is_within_root(real_root, full_d):
                    skipped += 1
                    continue
                safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            for fname in filenames:
                full_f = os.path.join(dirpath, fname)
                if _is_reparse_or_link(full_f) or not _is_within_root(real_root, full_f):
                    skipped += 1
                    continue
                try:
                    os.unlink(full_f)
                    removed_files += 1
                except OSError:
                    skipped += 1

            if os.path.normcase(dirpath) != norm_root:
                collected_dirs.append(dirpath)

        # Remove now-empty subdirectories bottom-up; never remove root itself.
        for dpath in reversed(collected_dirs):
            if _is_reparse_or_link(dpath) or not _is_within_root(real_root, dpath):
                skipped += 1
                continue
            try:
                os.rmdir(dpath)
                removed_dirs += 1
            except OSError:
                skipped += 1

    duration_ms = int((time.monotonic() - start) * 1000)
    summary = f"Removed {removed_files} file(s) and {removed_dirs} dir(s); skipped {skipped}."
    if notes:
        summary = f"{summary} {' '.join(notes)}"
    return ActionResult(
        ok=True,
        exit_code=0,
        stdout=summary,
        stderr="",
        duration_ms=duration_ms,
        reboot_required=False,
        message=summary,
    )


def _run_simple_cmd(
    cmd: Tuple[str, ...],
    *,
    timeout_s: float,
    encoding: str = "utf-8",
    reboot_required: bool = False,
    allow_exit_one_warning: bool = False,
) -> ActionResult:
    res = run_cancellable_subprocess(cmd, timeout_s=timeout_s, encoding=encoding, errors="replace")
    if res.timed_out:
        return ActionResult(
            ok=False,
            exit_code=res.returncode,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            reboot_required=reboot_required,
            message=f"Command timed out after {timeout_s:.0f}s",
        )
    if res.returncode == 0:
        return ActionResult(
            ok=True,
            exit_code=0,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            reboot_required=reboot_required,
            message="Completed successfully.",
        )
    if allow_exit_one_warning and res.returncode == 1:
        return ActionResult(
            ok=True,
            exit_code=1,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            reboot_required=reboot_required,
            message="Completed with partial reset warning (exit code 1); reboot to finish.",
        )
    return ActionResult(
        ok=False,
        exit_code=res.returncode,
        stdout=res.stdout,
        stderr=res.stderr,
        duration_ms=res.duration_ms,
        reboot_required=reboot_required,
        message=f"Command failed with exit code {res.returncode}.",
    )


def _renew_dhcp_exec(_params: Mapping[str, Any]) -> ActionResult:
    start = time.monotonic()
    try:
        rel = run_cancellable_subprocess(["ipconfig.exe", "/release"], timeout_s=30.0)
        if rel.timed_out:
            return ActionResult(
                ok=False,
                exit_code=rel.returncode,
                stdout=rel.stdout,
                stderr=rel.stderr,
                duration_ms=int((time.monotonic() - start) * 1000),
                message="ipconfig /release timed out.",
            )
        ren = run_cancellable_subprocess(["ipconfig.exe", "/renew"], timeout_s=60.0)
    except KeyboardInterrupt:
        print("Interrupted during DHCP renewal — run 'ipconfig /renew' if network stays disconnected.")
        raise

    duration_ms = int((time.monotonic() - start) * 1000)
    ok = (not ren.timed_out) and ren.returncode == 0
    msg = "DHCP lease renewed." if ok else "DHCP lease renewal failed; run 'ipconfig /renew' manually."
    return ActionResult(
        ok=ok,
        exit_code=ren.returncode,
        stdout=f"{rel.stdout}\n{ren.stdout}".strip(),
        stderr=f"{rel.stderr}\n{ren.stderr}".strip(),
        duration_ms=duration_ms,
        reboot_required=False,
        message=msg,
    )


def _poll_service_status(service_name: str, target_status: str, timeout_s: float) -> Tuple[bool, str]:
    """Poll ``psutil.win_service_get(service_name).status()`` until target."""
    deadline = time.monotonic() + timeout_s
    last_status = "unknown"
    while time.monotonic() <= deadline:
        try:
            svc = psutil.win_service_get(service_name)
            last_status = str(svc.status()).lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError) as exc:
            return False, f"Cannot query service '{service_name}': {exc}"
        if last_status == target_status:
            return True, last_status
        time.sleep(0.5)
    return False, f"Timed out waiting for '{service_name}' to reach '{target_status}' (last: {last_status})"


def _restart_safe_service_exec(params: Mapping[str, Any]) -> ActionResult:
    svc = str(params["service_name"])
    start = time.monotonic()

    try:
        current = str(psutil.win_service_get(svc).status()).lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError) as exc:
        return ActionResult(
            ok=False,
            exit_code=None,
            stdout="",
            stderr=str(exc),
            duration_ms=int((time.monotonic() - start) * 1000),
            message=f"Service '{svc}' is unavailable: {exc}",
        )

    stop_out = ""
    stop_err = ""
    if current != "stopped":
        stop_res = run_cancellable_subprocess(["sc.exe", "stop", svc], timeout_s=15.0)
        stop_out, stop_err = stop_res.stdout, stop_res.stderr
        # Exit code 1062 means the service is already not started.
        if stop_res.timed_out or stop_res.returncode not in (0, 1062):
            return ActionResult(
                ok=False,
                exit_code=stop_res.returncode,
                stdout=stop_out,
                stderr=stop_err,
                duration_ms=int((time.monotonic() - start) * 1000),
                message=f"Failed to stop '{svc}' (exit {stop_res.returncode}).",
            )
        stopped_ok, stop_detail = _poll_service_status(svc, "stopped", timeout_s=30.0)
        if not stopped_ok:
            return ActionResult(
                ok=False,
                exit_code=stop_res.returncode,
                stdout=stop_out,
                stderr=f"{stop_err}\n{stop_detail}".strip(),
                duration_ms=int((time.monotonic() - start) * 1000),
                message=stop_detail,
            )

    start_res = run_cancellable_subprocess(["sc.exe", "start", svc], timeout_s=15.0)
    combined_out = f"{stop_out}\n{start_res.stdout}".strip()
    combined_err = f"{stop_err}\n{start_res.stderr}".strip()
    if start_res.returncode == 1058:
        return ActionResult(
            ok=False,
            exit_code=1058,
            stdout=combined_out,
            stderr=combined_err,
            duration_ms=int((time.monotonic() - start) * 1000),
            message=f"Service '{svc}' is disabled (error 1058) and was not started.",
        )
    if start_res.timed_out or start_res.returncode != 0:
        return ActionResult(
            ok=False,
            exit_code=start_res.returncode,
            stdout=combined_out,
            stderr=combined_err,
            duration_ms=int((time.monotonic() - start) * 1000),
            message=f"Failed to start '{svc}' (exit {start_res.returncode}).",
        )

    running_ok, run_detail = _poll_service_status(svc, "running", timeout_s=30.0)
    return ActionResult(
        ok=running_ok,
        exit_code=start_res.returncode,
        stdout=combined_out,
        stderr=combined_err if running_ok else f"{combined_err}\n{run_detail}".strip(),
        duration_ms=int((time.monotonic() - start) * 1000),
        reboot_required=False,
        message=f"Service '{svc}' restarted." if running_ok else run_detail,
    )


def build_default_registry() -> ActionRegistry:
    """Create and populate the default 8-action registry."""
    registry = ActionRegistry()

    registry.register(ActionSpec(
        action_id="flush_dns",
        risk_tier=RiskTier.REVERSIBLE,
        timeout_s=30.0,
        validate_params=_validate_no_params,
        preview=lambda _p: "Flush the Windows DNS resolver cache (ipconfig.exe /flushdns).",
        execute=lambda _p: _run_simple_cmd(("ipconfig.exe", "/flushdns"), timeout_s=30.0),
    ))
    registry.register(ActionSpec(
        action_id="renew_dhcp_lease",
        risk_tier=RiskTier.REVERSIBLE,
        timeout_s=90.0,
        validate_params=_validate_no_params,
        preview=lambda _p: (
            "Release and renew DHCP lease (ipconfig.exe /release then /renew). "
            "Warning: causes a brief network disconnect."
        ),
        execute=_renew_dhcp_exec,
    ))
    registry.register(ActionSpec(
        action_id="clear_temp_files",
        risk_tier=RiskTier.REVERSIBLE,
        timeout_s=120.0,
        validate_params=_validate_no_params,
        preview=lambda _p: (
            "Delete unlocked temporary files inside %TEMP% and C:\\Windows\\Temp "
            "(skipping symlinks/junctions and locked files)."
        ),
        execute=_clear_temp_files_exec,
    ))
    registry.register(ActionSpec(
        action_id="restart_safe_service",
        risk_tier=RiskTier.REVERSIBLE,
        timeout_s=90.0,
        validate_params=_validate_service_params,
        preview=lambda p: (
            f"Stop and restart Windows service '{p['service_name']}' using sc.exe "
            "with stopped/running state polling."
        ),
        execute=_restart_safe_service_exec,
    ))
    registry.register(ActionSpec(
        action_id="run_sfc_scan",
        risk_tier=RiskTier.REQUIRES_RESTORE_POINT,
        timeout_s=1800.0,
        validate_params=_validate_no_params,
        preview=lambda _p: "Run System File Checker (sfc.exe /scannow). May take 10–30 minutes.",
        execute=lambda _p: _run_simple_cmd(
            ("sfc.exe", "/scannow"),
            timeout_s=1800.0,
            encoding="utf-16-le",
        ),
    ))
    registry.register(ActionSpec(
        action_id="run_dism_restorehealth",
        risk_tier=RiskTier.REQUIRES_RESTORE_POINT,
        timeout_s=1800.0,
        validate_params=_validate_no_params,
        preview=lambda _p: (
            "Repair Windows component store (DISM.exe /Online /Cleanup-Image /RestoreHealth). "
            "May take 10–30 minutes."
        ),
        execute=lambda _p: _run_simple_cmd(
            ("DISM.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"),
            timeout_s=1800.0,
            encoding="utf-8",
        ),
    ))
    registry.register(ActionSpec(
        action_id="reset_winsock",
        risk_tier=RiskTier.REQUIRES_RESTORE_POINT,
        timeout_s=60.0,
        validate_params=_validate_no_params,
        preview=lambda _p: "Reset Windows Winsock catalog (netsh.exe winsock reset). Reboot required.",
        execute=lambda _p: _run_simple_cmd(
            ("netsh.exe", "winsock", "reset"),
            timeout_s=60.0,
            reboot_required=True,
        ),
    ))
    registry.register(ActionSpec(
        action_id="reset_tcpip_stack",
        risk_tier=RiskTier.REQUIRES_RESTORE_POINT,
        timeout_s=60.0,
        validate_params=_validate_no_params,
        preview=lambda _p: "Reset TCP/IP stack (netsh.exe int ip reset). Reboot required.",
        execute=lambda _p: _run_simple_cmd(
            ("netsh.exe", "int", "ip", "reset"),
            timeout_s=60.0,
            reboot_required=True,
            allow_exit_one_warning=True,
        ),
    ))

    return registry
