"""Pre-release verification script for SuperDiagnosticTool Windows installers.

Checks:
1. --version matches src/version.py (and GITHUB_REF_NAME == v<version> if set).
2. release_installer/ contains ONLY SuperDiagnosticTool_Setup_v<version>.exe
   (and optionally SHA256SUMS.txt). Blocks raw binaries and _internal folders.
3. Installer size > 5 MB and <= 40 MB, and contains the Inno Setup binary signature.
4. PE ProductVersion / FileVersion metadata matches <version>.
5. Computes SHA256, writes release_installer/SHA256SUMS.txt, and verifies readback.
6. With --install-test: performs a silent /CURRENTUSER install into a temp dir,
   runs --version and --self-test on the installed binary, verifies HKCU uninstall
   registry entry (and absence in HKLM), checks Start Menu shortcuts, then runs
   silent uninstall and confirms full cleanup.

Usage:
  python scripts/verify_release.py --version 1.0.6 [--install-test]
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import winreg
from typing import List, Optional, Tuple

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION_FILE = os.path.join(ROOT_DIR, "src", "version.py")
ISS_FILE = os.path.join(ROOT_DIR, "setup_config.iss")
RELEASE_DIR = os.path.join(ROOT_DIR, "release_installer")
MIN_INSTALLER_BYTES = 5 * 1024 * 1024
MAX_INSTALLER_BYTES = 40 * 1024 * 1024


def ok(msg: str) -> None:
    print(f"[PASS] {msg}")


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}")


def read_repo_version() -> str:
    with open(VERSION_FILE, "r", encoding="utf-8") as fh:
        content = fh.read()
    match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not find __version__ in {VERSION_FILE}")
    return match.group(1).strip()


def read_app_id() -> str:
    with open(ISS_FILE, "r", encoding="utf-8") as fh:
        content = fh.read()
    # Inno Setup escapes literal '{' as '{{' in AppId={{GUID}
    match = re.search(r"^\s*AppId\s*=\s*\{\{([0-9A-Fa-f-]+)\}", content, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not parse AppId GUID from {ISS_FILE}")
    return f"{{{match.group(1).upper()}}}"


def norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)).rstrip("\\/")


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def has_inno_signature(path: str, max_bytes: int = 10 * 1024 * 1024) -> bool:
    needle = b"Inno Setup"
    overlap = len(needle) - 1
    prev_tail = b""
    read_total = 0
    with open(path, "rb") as fh:
        while read_total < max_bytes:
            chunk = fh.read(min(1024 * 1024, max_bytes - read_total))
            if not chunk:
                break
            read_total += len(chunk)
            if needle in (prev_tail + chunk):
                return True
            prev_tail = chunk[-overlap:]
    return False


def get_pe_version_info(path: str) -> dict:
    # Single-quote path safely for PowerShell literal string
    ps_path = path.replace("'", "''")
    ps_cmd = (
        f"(Get-Item -LiteralPath '{ps_path}').VersionInfo "
        "| Select-Object ProductVersion,FileVersion,ProductName | ConvertTo-Json"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def open_uninstall_key(root_hive, subkey: str, view_flag: int = 0) -> Optional[dict]:
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_READ | view_flag) as key:
            data = {}
            for name in ("DisplayName", "DisplayVersion", "InstallLocation", "QuietUninstallString", "UninstallString"):
                try:
                    val, _ = winreg.QueryValueEx(key, name)
                    data[name] = val
                except FileNotFoundError:
                    data[name] = None
            return data
    except FileNotFoundError:
        return None


def check_key_exists(root_hive, subkey: str, view_flag: int) -> bool:
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_READ | view_flag):
            return True
    except FileNotFoundError:
        return False


def run_quiet_uninstall_if_present(subkey: str) -> None:
    entry = open_uninstall_key(winreg.HKEY_CURRENT_USER, subkey, winreg.KEY_WOW64_64KEY)
    if not entry:
        return
    cmd = entry.get("QuietUninstallString") or entry.get("UninstallString")
    if cmd:
        print(f"    Pre-cleaning existing HKCU install: {cmd}")
        subprocess.run(cmd, shell=False)
        for _ in range(60):
            if not check_key_exists(winreg.HKEY_CURRENT_USER, subkey, winreg.KEY_WOW64_64KEY):
                break
            time.sleep(0.5)


def run_install_test(installer_path: str, version: str) -> List[str]:
    failures: List[str] = []
    app_id = read_app_id()
    uninstall_subkey = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}_is1"
    print(f"==> Running silent /CURRENTUSER install test (AppId={app_id})")

    run_quiet_uninstall_if_present(uninstall_subkey)

    temp_base = tempfile.gettempdir()
    install_dir = os.path.join(temp_base, "sdt_install_test")
    log_file = os.path.join(temp_base, "sdt_install.log")
    if os.path.exists(install_dir):
        shutil.rmtree(install_dir, ignore_errors=True)
    if os.path.exists(log_file):
        try:
            os.remove(log_file)
        except OSError:
            pass

    install_succeeded = False
    try:
        cmd = [
            installer_path,
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/CURRENTUSER",
            f"/DIR={install_dir}",
            f"/LOG={log_file}",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            fail(f"Silent install exited with code {proc.returncode}")
            failures.append(f"Silent install failed (exit {proc.returncode})")
            if os.path.isfile(log_file):
                with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                    tail = fh.readlines()[-40:]
                print("--- Installer log tail ---")
                print("".join(tail))
            return failures

        install_succeeded = True
        ok(f"Silent /CURRENTUSER install exited 0 -> {install_dir}")

        installed_exe = os.path.join(install_dir, "SuperDiagnosticTool.exe")
        if not os.path.isfile(installed_exe):
            fail(f"Installed executable missing: {installed_exe}")
            failures.append("Installed executable missing")
            return failures

        # Check --version
        ver_proc = subprocess.run([installed_exe, "--version"], capture_output=True, text=True)
        if ver_proc.returncode == 0 and version in ver_proc.stdout:
            ok(f"Installed --version: {ver_proc.stdout.strip()}")
        else:
            msg = f"Installed --version failed (exit {ver_proc.returncode}): {ver_proc.stdout.strip()}"
            fail(msg)
            failures.append(msg)

        # Check --self-test
        st_proc = subprocess.run([installed_exe, "--self-test"], capture_output=True, text=True)
        print("--- Installed --self-test stdout ---")
        print(st_proc.stdout.strip())
        if st_proc.stderr.strip():
            print("--- Installed --self-test stderr ---")
            print(st_proc.stderr.strip())
        if st_proc.returncode != 0:
            msg = f"Installed --self-test exited {st_proc.returncode}"
            fail(msg)
            failures.append(msg)
        else:
            try:
                payload = json.loads(st_proc.stdout)
                expected_reports = os.path.join(
                    os.environ.get("LOCALAPPDATA") or os.path.expanduser(os.path.join("~", "AppData", "Local")),
                    "SuperDiagnosticTool",
                    "AI_Reports",
                )
                if not payload.get("ok"):
                    msg = f"Installed --self-test returned ok=false: {payload.get('failures')}"
                    fail(msg)
                    failures.append(msg)
                elif norm(payload.get("reports_dir", "")) != norm(expected_reports):
                    msg = f"Installed reports_dir mismatch: {payload.get('reports_dir')} != {expected_reports}"
                    fail(msg)
                    failures.append(msg)
                else:
                    ok(f"Installed --self-test passed (reports_dir={payload.get('reports_dir')})")
            except json.JSONDecodeError as exc:
                msg = f"Installed --self-test emitted invalid JSON: {exc}"
                fail(msg)
                failures.append(msg)

        # Check HKCU uninstall registry key and absence in HKLM
        hkcu_entry = open_uninstall_key(winreg.HKEY_CURRENT_USER, uninstall_subkey, 0)
        if not hkcu_entry:
            msg = f"HKCU uninstall key missing: HKCU\\{uninstall_subkey}"
            fail(msg)
            failures.append(msg)
        else:
            disp_ver = hkcu_entry.get("DisplayVersion")
            inst_loc = hkcu_entry.get("InstallLocation") or ""
            if disp_ver != version:
                msg = f"HKCU DisplayVersion mismatch: {disp_ver!r} != {version!r}"
                fail(msg)
                failures.append(msg)
            elif norm(inst_loc) != norm(install_dir):
                msg = f"HKCU InstallLocation mismatch: {inst_loc!r} != {install_dir!r}"
                fail(msg)
                failures.append(msg)
            else:
                ok(f"HKCU uninstall key verified (DisplayVersion={disp_ver}, InstallLocation={inst_loc})")

        hklm_64 = check_key_exists(winreg.HKEY_LOCAL_MACHINE, uninstall_subkey, winreg.KEY_WOW64_64KEY)
        hklm_32 = check_key_exists(winreg.HKEY_LOCAL_MACHINE, uninstall_subkey, winreg.KEY_WOW64_32KEY)
        if hklm_64 or hklm_32:
            msg = f"Unexpected HKLM uninstall key during /CURRENTUSER install (64={hklm_64}, 32={hklm_32})"
            fail(msg)
            failures.append(msg)
        else:
            ok("Verified uninstall key is absent from HKLM (64-bit and WOW6432)")

        # Check Start Menu shortcuts
        appdata = os.environ.get("APPDATA") or os.path.expanduser(os.path.join("~", "AppData", "Roaming"))
        sm_dir = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Super Diagnostic Tool")
        expected_links = [
            "Super Diagnostic Tool.lnk",
            "Open Diagnostic Reports.lnk",
            "Uninstall Super Diagnostic Tool.lnk",
        ]
        if not os.path.isdir(sm_dir):
            msg = f"Start Menu group folder missing: {sm_dir}"
            fail(msg)
            failures.append(msg)
        else:
            actual_links = sorted(os.listdir(sm_dir))
            missing_links = [lnk for lnk in expected_links if lnk not in actual_links]
            if missing_links:
                msg = f"Missing Start Menu shortcuts: {missing_links} (found: {actual_links})"
                fail(msg)
                failures.append(msg)
            else:
                ok(f"Start Menu shortcuts verified in {sm_dir}: {actual_links}")
    finally:
        if install_succeeded:
            unins_exe = os.path.join(install_dir, "unins000.exe")
            appdata = os.environ.get("APPDATA") or os.path.expanduser(os.path.join("~", "AppData", "Roaming"))
            sm_dir = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Super Diagnostic Tool")
            if os.path.isfile(unins_exe):
                print(f"==> Running silent uninstall: {unins_exe}")
                u_proc = subprocess.run(
                    [unins_exe, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
                    capture_output=True,
                    text=True,
                )
                if u_proc.returncode != 0:
                    msg = f"Silent uninstall exited with code {u_proc.returncode}"
                    fail(msg)
                    failures.append(msg)
                # Poll up to 90s because Inno Setup's uninstaller hands off to a temp copy
                deadline = time.time() + 90
                dir_gone = key_gone = sm_gone = False
                while time.time() < deadline:
                    dir_gone = not os.path.exists(install_dir)
                    key_gone = not check_key_exists(winreg.HKEY_CURRENT_USER, uninstall_subkey, 0)
                    sm_gone = not os.path.exists(sm_dir)
                    if dir_gone and key_gone and sm_gone:
                        break
                    time.sleep(1.0)
                if dir_gone and key_gone and sm_gone:
                    ok("Silent uninstall cleanup verified (install dir, HKCU key, and Start Menu folder removed)")
                else:
                    msg = (
                        f"Incomplete uninstall cleanup after 90s: "
                        f"dir_gone={dir_gone}, key_gone={key_gone}, sm_gone={sm_gone}"
                    )
                    fail(msg)
                    failures.append(msg)
            else:
                msg = f"Uninstaller not found: {unins_exe}"
                fail(msg)
                failures.append(msg)

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify SuperDiagnosticTool release installer artifacts.")
    parser.add_argument("--version", required=True, help="Expected release version (X.Y.Z, without leading 'v').")
    parser.add_argument("--install-test", action="store_true", help="Run silent /CURRENTUSER install/uninstall test.")
    args = parser.parse_args()

    version = args.version.strip()
    expected_installer_name = f"SuperDiagnosticTool_Setup_v{version}.exe"
    installer_path = os.path.join(RELEASE_DIR, expected_installer_name)
    checksums_path = os.path.join(RELEASE_DIR, "SHA256SUMS.txt")
    failures: List[str] = []

    print(f"=== Release Verification: v{version} ===")

    # 1. Version consistency
    repo_version = read_repo_version()
    if version != repo_version:
        msg = f"--version ({version}) does not match src/version.py ({repo_version})"
        fail(msg)
        failures.append(msg)
    else:
        ok(f"Version matches src/version.py: {version}")

    gh_ref = os.environ.get("GITHUB_REF_NAME")
    if gh_ref:
        expected_tag = f"v{version}"
        if gh_ref != expected_tag:
            msg = f"GITHUB_REF_NAME ({gh_ref}) does not match expected tag ({expected_tag})"
            fail(msg)
            failures.append(msg)
        else:
            ok(f"GITHUB_REF_NAME matches expected tag: {gh_ref}")

    # 2. release_installer/ contents hygiene
    if not os.path.isdir(RELEASE_DIR):
        msg = f"Release directory does not exist: {RELEASE_DIR}"
        fail(msg)
        return 1

    entries = sorted(os.listdir(RELEASE_DIR))
    allowed = {expected_installer_name, "SHA256SUMS.txt"}
    unexpected = [e for e in entries if e not in allowed]
    if unexpected:
        for item in unexpected:
            item_lower = item.lower()
            if item_lower == "superdiagnostictool.exe":
                msg = f"Forbidden file in release_installer/: {item} (raw binary must never be published)"
            elif item_lower.endswith(".exe"):
                msg = f"Unexpected executable in release_installer/: {item} (raw binary must never be published)"
            elif item_lower == "_internal":
                msg = f"Forbidden directory in release_installer/: {item} (PyInstaller internal folder must never be published)"
            else:
                msg = f"Unexpected entry in release_installer/: {item}"
            fail(msg)
            failures.append(msg)

    if not os.path.isfile(installer_path):
        msg = f"Expected installer missing: {installer_path}"
        fail(msg)
        return 1

    if not unexpected:
        ok(f"release_installer/ contents strictly clean: {entries}")

    # 3. Size and Inno Setup signature
    size_bytes = os.path.getsize(installer_path)
    size_mb = size_bytes / (1024 * 1024)
    if size_bytes <= MIN_INSTALLER_BYTES:
        msg = f"Installer too small ({size_bytes:,} bytes; expected > {MIN_INSTALLER_BYTES:,})"
        fail(msg)
        failures.append(msg)
    elif size_bytes > MAX_INSTALLER_BYTES:
        msg = (
            f"Installer exceeds 40 MB ceiling "
            f"({size_bytes:,} bytes / {size_mb:.2f} MB > {MAX_INSTALLER_BYTES:,})"
        )
        fail(msg)
        failures.append(msg)
    else:
        ok(f"Installer size OK: {size_bytes:,} bytes ({size_mb:.2f} MB)")

    if not has_inno_signature(installer_path):
        msg = "Inno Setup signature not found in installer binary"
        fail(msg)
        failures.append(msg)
    else:
        ok("Inno Setup signature detected in installer binary")

    # 4. PE version metadata
    try:
        pe_info = get_pe_version_info(installer_path)
        prod_ver = (pe_info.get("ProductVersion") or "").strip()
        file_ver = (pe_info.get("FileVersion") or "").strip()
        prod_name = (pe_info.get("ProductName") or "").strip()
        if prod_ver != version or not file_ver.startswith(version):
            msg = f"PE version mismatch: ProductVersion={prod_ver!r}, FileVersion={file_ver!r}, expected={version!r}"
            fail(msg)
            failures.append(msg)
        else:
            ok(f"PE metadata verified (ProductName={prod_name!r}, ProductVersion={prod_ver!r}, FileVersion={file_ver!r})")
    except Exception as exc:
        msg = f"Failed to read PE version metadata: {exc}"
        fail(msg)
        failures.append(msg)

    # 5. SHA256SUMS.txt generation and readback verification
    computed = sha256_file(installer_path)
    checksum_line = f"{computed}  {expected_installer_name}\n"
    with open(checksums_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(checksum_line)
    with open(checksums_path, "r", encoding="utf-8") as fh:
        readback = fh.read().strip()
    expected_readback = f"{computed}  {expected_installer_name}"
    if readback != expected_readback:
        msg = f"SHA256SUMS.txt readback mismatch: {readback!r} != {expected_readback!r}"
        fail(msg)
        failures.append(msg)
    else:
        ok(f"SHA256SUMS.txt written and verified: {readback}")

    # 6. Optional silent install/uninstall test
    if args.install_test:
        failures.extend(run_install_test(installer_path, version))

    print()
    if failures:
        print(f"=== VERIFICATION FAILED ({len(failures)} error(s)) ===")
        return 1
    print("=== VERIFICATION PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
