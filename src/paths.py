"""Runtime path resolution for both development and frozen (PyInstaller) modes.

Separates:
- resource_dir(): Read-only bundled assets (sys._MEIPASS when frozen, repo root in dev).
- app_dir(): Directory containing the executable (install dir when frozen, repo root in dev).
- user_data_dir(): Writable per-user data directory (%LOCALAPPDATA%\\SuperDiagnosticTool),
  avoiding Program Files permission errors, OneDrive sync locks, and Defender
  Controlled Folder Access.
- reports_dir(): Writable diagnostic reports/scripts directory under user_data_dir().
- logs_dir(): Writable structured log and audit directory under user_data_dir().
"""

import os
import sys

from src.version import APP_NAME


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def repo_root() -> str:
    """Return the repository root directory (valid in dev mode)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resource_dir() -> str:
    """Return the directory containing bundled read-only assets.

    In PyInstaller --onedir builds this resolves to ``<app>\\_internal``.
    In development mode it resolves to the repository root.
    """
    if is_frozen():
        return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    return repo_root()


def app_dir() -> str:
    """Return the directory containing the running executable (or repo root in dev)."""
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return repo_root()


def user_data_dir(create: bool = False) -> str:
    """Return the per-user writable data directory under %LOCALAPPDATA%."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.path.expanduser(
        os.path.join("~", "AppData", "Local")
    )
    path = os.path.join(local_app_data, APP_NAME)
    if create:
        os.makedirs(path, exist_ok=True)
    return path


def reports_dir(create: bool = True) -> str:
    """Return the writable AI_Reports directory under user_data_dir()."""
    path = os.path.join(user_data_dir(create=create), "AI_Reports")
    if create:
        os.makedirs(path, exist_ok=True)
    return path


def logs_dir(create: bool = False) -> str:
    """Return the writable logs directory under user_data_dir().

    Defaults to ``create=False`` so importing modules never creates
    directories under ``%LOCALAPPDATA%``; callers pass ``create=True``
    lazily on first write.
    """
    path = os.path.join(user_data_dir(create=create), "logs")
    if create:
        os.makedirs(path, exist_ok=True)
    return path
