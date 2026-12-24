"""Reproducible Windows build script for SuperDiagnosticTool.

Produces:
  - Raw PyInstaller --onedir bundle (INTERNAL ONLY, never publish):
      dist\\SuperDiagnosticTool\\SuperDiagnosticTool.exe
  - Distributable Inno Setup installer:
      release_installer\\SuperDiagnosticTool_Setup_v<version>.exe

Usage:
  python build.py [--skip-installer] [--fresh-venv]
"""

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import List, Optional, Tuple

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
VERSION_FILE = os.path.join(ROOT_DIR, "src", "version.py")
REQ_FILE = os.path.join(ROOT_DIR, "requirements.txt")
REQ_BUILD_FILE = os.path.join(ROOT_DIR, "requirements-build.txt")
ICON_FILE = os.path.join(ROOT_DIR, "icon.ico")
LICENSE_FILE = os.path.join(ROOT_DIR, "LICENSE")
ENTRY_SCRIPT = os.path.join(ROOT_DIR, "super_diagnose_v2.py")
ISS_FILE = os.path.join(ROOT_DIR, "setup_config.iss")

VENV_DIR = os.path.join(ROOT_DIR, ".build-venv")
BUILD_DIR = os.path.join(ROOT_DIR, "build")
DIST_DIR = os.path.join(ROOT_DIR, "dist")
RELEASE_DIR = os.path.join(ROOT_DIR, "release_installer")
APP_DIST_DIR = os.path.join(DIST_DIR, "SuperDiagnosticTool")
APP_EXE = os.path.join(APP_DIST_DIR, "SuperDiagnosticTool.exe")

APP_CRITICAL_PREFIXES = (
    "src",
    "psutil",
    "rich",
    "keyring",
    "google",
    "pydantic",
    "pydantic_core",
    "httpx2",
    "httpcore2",
    "anyio",
    "certifi",
)


def read_version() -> str:
    """Read __version__ from src/version.py without importing app dependencies."""
    with open(VERSION_FILE, "r", encoding="utf-8") as fh:
        content = fh.read()
    match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find __version__ in {VERSION_FILE}")
    version = match.group(1).strip()
    if not re.match(r"^\d+\.\d+\.\d+$", version):
        raise RuntimeError(f"Version '{version}' must match X.Y.Z format")
    return version


def _handle_remove_readonly(func, path, exc_info):
    """Clear read-only attribute and retry deletion."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        raise exc_info[1]


def safe_rmtree(path: str, retries: int = 3) -> None:
    """Remove a directory tree with read-only handling and retry for transient locks."""
    if not os.path.exists(path):
        return
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            shutil.rmtree(path, onerror=_handle_remove_readonly)
            return
        except OSError as exc:
            last_err = exc
            if attempt < retries:
                print(f"[WARN] Transient lock removing {path} (attempt {attempt}/{retries}): {exc}")
                time.sleep(1.5)
    raise RuntimeError(f"Failed to remove {path}: {last_err}")


def run_step(cmd: List[str], cwd: Optional[str] = None, label: str = "") -> None:
    """Run a command with list-form args and streamed output; fail on non-zero exit."""
    display = " ".join(cmd)
    if label:
        print(f"==> {label}")
    print(f"    $ {display}")
    proc = subprocess.run(cmd, cwd=cwd or ROOT_DIR)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {display}")


def setup_build_venv(fresh: bool = False) -> str:
    """Create or reuse isolated .build-venv and install pinned dependencies."""
    venv_python = os.path.join(VENV_DIR, "Scripts", "python.exe")
    if fresh and os.path.exists(VENV_DIR):
        print(f"==> Removing existing build venv: {VENV_DIR}")
        safe_rmtree(VENV_DIR)

    if not os.path.isfile(venv_python):
        run_step(
            [sys.executable, "-m", "venv", VENV_DIR],
            label="Creating isolated build venv (.build-venv)",
        )

    run_step(
        [venv_python, "-m", "pip", "install", "--upgrade", "pip"],
        label="Upgrading pip in .build-venv",
    )
    run_step(
        [venv_python, "-m", "pip", "install", "-r", REQ_FILE, "-r", REQ_BUILD_FILE],
        label="Installing runtime and build dependencies in .build-venv",
    )

    stale_check = subprocess.run(
        [venv_python, "-m", "pip", "show", "google-generativeai"],
        capture_output=True,
        text=True,
    )
    if stale_check.returncode == 0:
        print("[WARN] Stale legacy package 'google-generativeai' detected in .build-venv; uninstalling...")
        run_step(
            [venv_python, "-m", "pip", "uninstall", "-y", "google-generativeai"],
            label="Removing stale google-generativeai from .build-venv",
        )

    os.makedirs(BUILD_DIR, exist_ok=True)
    freeze_path = os.path.join(BUILD_DIR, "build-freeze.txt")
    freeze_proc = subprocess.run(
        [venv_python, "-m", "pip", "freeze"],
        capture_output=True,
        text=True,
        check=True,
    )
    with open(freeze_path, "w", encoding="utf-8") as fh:
        fh.write(freeze_proc.stdout)
    pkg_count = len([ln for ln in freeze_proc.stdout.splitlines() if ln.strip()])
    print(f"    Wrote {freeze_path} ({pkg_count} packages)")
    return venv_python


def write_version_info(version: str) -> str:
    """Generate PyInstaller VSVersionInfo file in build\\version_info.txt."""
    major, minor, patch = (int(p) for p in version.split("."))
    ver_tuple = (major, minor, patch, 0)
    content = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={ver_tuple},
    prodvers={ver_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          u'040904B0',
          [
            StringStruct(u'CompanyName', u'Hossam Guettaf - Open Source'),
            StringStruct(u'FileDescription', u'Super Diagnostic Tool'),
            StringStruct(u'FileVersion', u'{version}'),
            StringStruct(u'InternalName', u'SuperDiagnosticTool.exe'),
            StringStruct(u'LegalCopyright', u'Copyright (c) 2026 Hossam Guettaf (GPL-3.0)'),
            StringStruct(u'OriginalFilename', u'SuperDiagnosticTool.exe'),
            StringStruct(u'ProductName', u'Super Diagnostic Tool'),
            StringStruct(u'ProductVersion', u'{version}')
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    os.makedirs(BUILD_DIR, exist_ok=True)
    path = os.path.join(BUILD_DIR, "version_info.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def report_missing_modules() -> None:
    """Parse PyInstaller warn file and print summary of missing modules."""
    warn_file = os.path.join(BUILD_DIR, "SuperDiagnosticTool", "warn-SuperDiagnosticTool.txt")
    print("==> Missing-module check")
    if not os.path.isfile(warn_file):
        print(f"    [WARN] Warning file not found: {warn_file}")
        return

    with open(warn_file, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()

    missing_lines = [ln.strip() for ln in lines if ln.startswith("missing module named ")]
    print(f"    Total 'missing module' entries in warn file: {len(missing_lines)}")

    app_critical: List[str] = []
    for ln in missing_lines:
        # Format: missing module named <name> - imported by ... (<condition>)
        match = re.match(r"^missing module named\s+['\"]?([^'\"\s]+)['\"]?(.*)$", ln)
        if not match:
            continue
        mod_name, rest = match.group(1), match.group(2)
        top = mod_name.split(".")[0]
        if top not in APP_CRITICAL_PREFIXES:
            continue
        lower_rest = rest.lower()
        if any(tag in lower_rest for tag in ("(optional)", "(conditional)", "(delayed, optional)", "(delayed, conditional)")):
            continue
        app_critical.append(ln)

    if app_critical:
        print(f"    App-critical missing module lines ({len(app_critical)}):")
        for ln in app_critical:
            print(f"      - {ln}")
    else:
        print("    No app-critical missing modules")


def smoke_test_frozen_app(expected_version: str) -> None:
    """Run --version and --self-test on the built --onedir executable."""
    if not os.path.isfile(APP_EXE):
        raise RuntimeError(f"Expected built executable not found: {APP_EXE}")

    print("==> Smoke test: --version")
    ver_proc = subprocess.run([APP_EXE, "--version"], capture_output=True, text=True)
    print(f"    stdout: {ver_proc.stdout.strip()}")
    if ver_proc.stderr.strip():
        print(f"    stderr: {ver_proc.stderr.strip()}")
    if ver_proc.returncode != 0 or expected_version not in ver_proc.stdout:
        raise RuntimeError(
            f"--version check failed (exit {ver_proc.returncode}): expected '{expected_version}' in '{ver_proc.stdout.strip()}'"
        )

    print("==> Smoke test: --self-test")
    st_proc = subprocess.run([APP_EXE, "--self-test"], capture_output=True, text=True)
    if st_proc.stdout.strip():
        print(st_proc.stdout.strip())
    if st_proc.stderr.strip():
        print(f"    [stderr]: {st_proc.stderr.strip()}")
    if st_proc.returncode != 0:
        raise RuntimeError(f"--self-test failed with exit code {st_proc.returncode}")

    try:
        payload = json.loads(st_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"--self-test did not output valid JSON: {exc}") from exc

    if not payload.get("ok"):
        raise RuntimeError(f"--self-test reported ok=false: {payload.get('failures')}")


def locate_iscc() -> Tuple[str, str]:
    """Locate Inno Setup 6 compiler (ISCC.exe) deterministically."""
    env_iscc = os.environ.get("ISCC_PATH")
    if env_iscc and os.path.isfile(env_iscc):
        return env_iscc, "env:ISCC_PATH"

    for name in ("ISCC", "iscc.exe"):
        found = shutil.which(name)
        if found:
            return found, f"PATH:{name}"

    candidates = []
    pf_x86 = os.environ.get("ProgramFiles(x86)")
    if pf_x86:
        candidates.append(os.path.join(pf_x86, "Inno Setup 6", "ISCC.exe"))
    pf = os.environ.get("ProgramFiles")
    if pf:
        candidates.append(os.path.join(pf, "Inno Setup 6", "ISCC.exe"))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(os.path.join(local_app, "Programs", "Inno Setup 6", "ISCC.exe"))

    for cand in candidates:
        if os.path.isfile(cand):
            return cand, "standard-path"

    searched = [f"ISCC_PATH={env_iscc!r}", "PATH (ISCC/iscc.exe)"] + candidates
    raise RuntimeError("Could not locate ISCC.exe. Searched:\n  - " + "\n  - ".join(searched))


def build_installer(version: str) -> str:
    """Compile setup_config.iss with ISCC.exe into release_installer\\."""
    iscc_path, source = locate_iscc()
    print(f"==> Building Inno Setup installer using ISCC.exe ({source}): {iscc_path}")
    os.makedirs(RELEASE_DIR, exist_ok=True)
    run_step(
        [iscc_path, "/Qp", f"/DAppVersion={version}", ISS_FILE],
        cwd=ROOT_DIR,
        label="Running Inno Setup compiler",
    )
    installer_path = os.path.join(RELEASE_DIR, f"SuperDiagnosticTool_Setup_v{version}.exe")
    if not os.path.isfile(installer_path):
        raise RuntimeError(f"Expected installer not found after ISCC build: {installer_path}")
    size_bytes = os.path.getsize(installer_path)
    size_mb = size_bytes / (1024 * 1024)
    print(f"[OK] Installer created: {installer_path} ({size_bytes:,} bytes / {size_mb:.2f} MB)")
    return installer_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build SuperDiagnosticTool and its Windows installer.")
    parser.add_argument("--skip-installer", action="store_true", help="Skip Inno Setup compilation.")
    parser.add_argument("--fresh-venv", action="store_true", help="Recreate .build-venv from scratch.")
    args = parser.parse_args()

    version = read_version()
    print(f"SuperDiagnosticTool Build Pipeline - v{version}")
    print(f"Repo root: {ROOT_DIR}")

    print("==> Cleaning stale outputs (build/, dist/, release_installer/)")
    for folder in (BUILD_DIR, DIST_DIR, RELEASE_DIR):
        safe_rmtree(folder)

    venv_python = setup_build_venv(fresh=args.fresh_venv)
    version_info_path = write_version_info(version)

    pyinstaller_cmd = [
        venv_python, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--console",
        "--name", "SuperDiagnosticTool",
        "--icon", ICON_FILE,
        "--version-file", version_info_path,
        "--add-data", f"{ICON_FILE};.",
        "--add-data", f"{LICENSE_FILE};.",
        "--collect-submodules", "src",
        "--collect-submodules", "rich",
        "--collect-submodules", "google.genai",
        "--copy-metadata", "google-genai",
        "--collect-data", "certifi",
        "--collect-all", "pydantic_core",
        "--copy-metadata", "pydantic",
        "--collect-submodules", "httpx2",
        "--collect-submodules", "httpcore2",
        "--hidden-import", "anyio._backends._asyncio",
        "--hidden-import", "keyring.backends.Windows",
        "--copy-metadata", "keyring",
        "--distpath", DIST_DIR,
        "--workpath", BUILD_DIR,
        "--specpath", BUILD_DIR,
        ENTRY_SCRIPT,
    ]
    run_step(pyinstaller_cmd, cwd=ROOT_DIR, label="Building PyInstaller --onedir bundle")

    report_missing_modules()
    smoke_test_frozen_app(version)

    if args.skip_installer:
        print("[OK] --skip-installer set; raw bundle ready at dist\\SuperDiagnosticTool\\ (do NOT publish)")
    else:
        build_installer(version)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
