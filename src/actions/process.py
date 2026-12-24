"""Shared cancellable binary-mode subprocess helper.

Uses ``subprocess.Popen(..., text=False, shell=False)`` so stdout/stderr are
decoded explicitly (avoiding Windows ANSI defaults and PowerShell 5.1 BOM
pitfalls) and so the single active child handle can be terminated cleanly on
timeout or ``KeyboardInterrupt`` without touching grandchild servicing tools.
"""

from dataclasses import dataclass
import subprocess
import threading
import time
from typing import Mapping, Optional, Sequence

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PROC: Optional[subprocess.Popen] = None


@dataclass(frozen=True)
class SubprocessResult:
    """Outcome of a cancellable subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int


def _safe_kill_and_wait(proc: subprocess.Popen, wait_timeout: float = 5.0) -> None:
    """Terminate a direct child process and bound the wait."""
    try:
        if proc.poll() is None:
            proc.kill()
    except (ProcessLookupError, OSError):
        pass
    try:
        proc.wait(timeout=wait_timeout)
    except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
        pass


def terminate_active_process(wait_timeout: float = 5.0) -> bool:
    """Kill the currently registered active child process, if any."""
    with _ACTIVE_LOCK:
        proc = _ACTIVE_PROC
    if proc is None:
        return False
    _safe_kill_and_wait(proc, wait_timeout=wait_timeout)
    return True


def run_cancellable_subprocess(
    cmd: Sequence[str],
    *,
    timeout_s: float,
    encoding: str = "utf-8",
    errors: str = "replace",
    stdin_text: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> SubprocessResult:
    """Run a command with ``shell=False`` and bounded timeout/cancellation."""
    global _ACTIVE_PROC

    if not cmd:
        raise ValueError("cmd must be a non-empty sequence of strings")

    start = time.monotonic()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    stdin_bytes = stdin_text.encode("utf-8") if stdin_text is not None else None
    proc: Optional[subprocess.Popen] = None
    stdout_bytes = b""
    stderr_bytes = b""
    timed_out = False
    returncode = -1

    try:
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            text=False,
            env=dict(env) if env is not None else None,
            creationflags=creationflags,
        )
        with _ACTIVE_LOCK:
            _ACTIVE_PROC = proc

        try:
            stdout_bytes, stderr_bytes = proc.communicate(
                input=stdin_bytes,
                timeout=timeout_s,
            )
            returncode = proc.returncode if proc.returncode is not None else -1
        except subprocess.TimeoutExpired:
            timed_out = True
            _safe_kill_and_wait(proc, wait_timeout=5.0)
            try:
                stdout_bytes, stderr_bytes = proc.communicate(timeout=2.0)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                stdout_bytes = stdout_bytes or b""
                stderr_bytes = stderr_bytes or b""
            returncode = proc.returncode if proc.returncode is not None else -1
        except KeyboardInterrupt:
            _safe_kill_and_wait(proc, wait_timeout=5.0)
            raise
    finally:
        if proc is not None:
            _safe_kill_and_wait(proc, wait_timeout=5.0)
            with _ACTIVE_LOCK:
                if _ACTIVE_PROC is proc:
                    _ACTIVE_PROC = None

    duration_ms = int((time.monotonic() - start) * 1000)
    return SubprocessResult(
        returncode=returncode,
        stdout=stdout_bytes.decode(encoding, errors=errors),
        stderr=stderr_bytes.decode(encoding, errors=errors),
        timed_out=timed_out,
        duration_ms=duration_ms,
    )
