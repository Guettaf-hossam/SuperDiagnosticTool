"""Thin entrypoint shim for SuperDiagnosticTool.

Handles pre-UAC flags (``--version``, ``--self-test``, ``--open-reports``)
without triggering elevation or importing heavy online SDKs, then delegates
elevated execution lazily to ``src.cli.run``.
"""

import ctypes
import os
import platform
import subprocess
import sys

from src.paths import is_frozen, reports_dir
from src.version import APP_NAME, __version__


def is_admin() -> bool:
    """Return True when running with administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def relaunch_as_admin() -> None:
    """Re-launch this process with UAC elevation, preserving ``sys.argv[1:]``."""
    exe = sys.executable
    if is_frozen():
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + sys.argv[1:])
    rc = int(ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1))
    sys.exit(0 if rc > 32 else 1)


def main() -> int:
    if platform.system() != "Windows":
        print("ERROR: This tool only supports Windows.", file=sys.stderr)
        return 1
    if not is_admin():
        relaunch_as_admin()
    from src.cli import run

    return run(sys.argv[1:])


if __name__ == "__main__":
    if "--version" in sys.argv[1:]:
        print(f"{APP_NAME} {__version__}")
        sys.exit(0)
    if "--self-test" in sys.argv[1:]:
        from src.selftest import run_self_test

        sys.exit(run_self_test())
    if "--open-reports" in sys.argv[1:]:
        os.startfile(reports_dir(create=True))
        sys.exit(0)
    raise SystemExit(main())
