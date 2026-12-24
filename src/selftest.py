"""Non-interactive runtime self-test for frozen and development builds.

Invoked via ``SuperDiagnosticTool.exe --self-test`` before any UAC elevation.
Prints a JSON report to stdout and exits 0 if all checks pass, 1 otherwise.
"""

import importlib
import json
import os
import sys
import tempfile
from typing import Any, Dict, List

INTERNAL_MODULES = [
    "src",
    "src.version",
    "src.paths",
    "src.actions",
    "src.actions.process",
    "src.actions.registry",
    "src.actions.catalog",
    "src.collectors",
    "src.collectors.native",
    "src.collectors.ps_batch",
    "src.rules",
    "src.redactor",
    "src.reporting",
    "src.ai",
    "src.ai.schemas",
    "src.ai.gemini_client",
    "src.cli",
    "src.safety",
    "src.safety.audit",
    "src.safety.advisory_guard",
    "src.safety.restore_point",
    "src.security",
    "src.security.credential_vault",
]

THIRD_PARTY_MODULES = [
    "psutil",
    "google.genai",
    "pydantic",
    "pydantic_core",
    "httpx2",
    "httpcore2",
    "anyio",
    "certifi",
    "rich",
    "rich.console",
    "rich.progress",
    "rich.panel",
    "rich.prompt",
    "rich.table",
    "keyring",
    "keyring.backends.Windows",
]

BUNDLED_ASSETS = [
    "icon.ico",
    "LICENSE",
]


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def run_self_test() -> int:
    """Run all runtime integrity checks and print ASCII JSON to stdout."""
    failures: List[str] = []
    result: Dict[str, Any] = {
        "ok": False,
        "version": None,
        "frozen": bool(getattr(sys, "frozen", False)),
        "executable": sys.executable,
        "resource_dir": None,
        "app_dir": None,
        "user_data_dir": None,
        "reports_dir": None,
        "internal_imports": {},
        "third_party_imports": {},
        "keyring_backend": None,
        "psutil_cpu_count": None,
        "bundled_assets": {},
        "reports_dir_writable": False,
        "reports_dir_safe_location": False,
        "failures": failures,
    }

    # Version and path resolution
    try:
        from src.version import APP_NAME, __version__
        from src.paths import app_dir, reports_dir, resource_dir, user_data_dir

        res_dir = resource_dir()
        a_dir = app_dir()
        u_dir = user_data_dir(create=False)
        r_dir = reports_dir(create=True)

        result["version"] = __version__
        result["resource_dir"] = res_dir
        result["app_dir"] = a_dir
        result["user_data_dir"] = u_dir
        result["reports_dir"] = r_dir

        expected_local = os.environ.get("LOCALAPPDATA") or os.path.expanduser(
            os.path.join("~", "AppData", "Local")
        )
        expected_reports = os.path.join(expected_local, APP_NAME, "AI_Reports")
        in_res = _norm(r_dir).startswith(_norm(res_dir) + os.sep) or _norm(r_dir) == _norm(res_dir)
        has_mei = "_mei" in _norm(r_dir)
        matches_expected = _norm(r_dir) == _norm(expected_reports)

        result["reports_dir_safe_location"] = (not in_res) and (not has_mei) and matches_expected
        if in_res:
            failures.append(f"reports_dir is inside resource_dir: {r_dir}")
        if has_mei:
            failures.append(f"reports_dir points to PyInstaller _MEI temp dir: {r_dir}")
        if not matches_expected:
            failures.append(
                f"reports_dir ({r_dir}) does not match expected LOCALAPPDATA path ({expected_reports})"
            )
    except Exception as exc:
        failures.append(f"path/version check failed: {exc!r}")

    # Internal module imports
    for mod_name in INTERNAL_MODULES:
        try:
            importlib.import_module(mod_name)
            result["internal_imports"][mod_name] = "ok"
        except Exception as exc:
            result["internal_imports"][mod_name] = f"ERROR: {exc!r}"
            failures.append(f"failed to import internal module {mod_name}: {exc!r}")

    # Third-party module imports
    for mod_name in THIRD_PARTY_MODULES:
        try:
            importlib.import_module(mod_name)
            result["third_party_imports"][mod_name] = "ok"
        except Exception as exc:
            result["third_party_imports"][mod_name] = f"ERROR: {exc!r}"
            failures.append(f"failed to import third-party module {mod_name}: {exc!r}")

    # Keyring Windows backend check (read-only; never writes credentials)
    try:
        import keyring

        backend = keyring.get_keyring()
        backend_name = f"{backend.__class__.__module__}.{backend.__class__.__name__}"
        result["keyring_backend"] = backend_name
        if "win" not in backend.__class__.__name__.lower():
            failures.append(f"unexpected keyring backend (expected Windows): {backend_name}")
    except Exception as exc:
        failures.append(f"keyring backend check failed: {exc!r}")

    # psutil runtime check
    try:
        import psutil

        cpu_count = psutil.cpu_count()
        result["psutil_cpu_count"] = cpu_count
        if not isinstance(cpu_count, int) or cpu_count < 1:
            failures.append(f"psutil.cpu_count() returned invalid value: {cpu_count!r}")
    except Exception as exc:
        failures.append(f"psutil runtime check failed: {exc!r}")

    # Offline schema & certifi CA bundle integrity checks (no new top-level JSON keys)
    try:
        from src.ai.schemas import DiagnosticResponse

        schema = DiagnosticResponse.model_json_schema()
        if not isinstance(schema, dict) or "properties" not in schema:
            failures.append("DiagnosticResponse.model_json_schema() did not return properties")
    except Exception as exc:
        failures.append(f"DiagnosticResponse schema check failed: {exc!r}")

    try:
        import certifi

        ca_path = certifi.where()
        if not ca_path or not os.path.isfile(ca_path):
            failures.append(f"certifi CA bundle missing: {ca_path!r}")
    except Exception as exc:
        failures.append(f"certifi CA bundle check failed: {exc!r}")

    # Bundled asset check
    res_dir_val = result.get("resource_dir")
    if res_dir_val:
        for asset in BUNDLED_ASSETS:
            asset_path = os.path.join(res_dir_val, asset)
            exists = os.path.isfile(asset_path)
            result["bundled_assets"][asset] = exists
            if not exists:
                failures.append(f"missing bundled asset in resource_dir: {asset_path}")

    # Writable reports_dir check
    r_dir_val = result.get("reports_dir")
    if r_dir_val:
        tmp_path = None
        try:
            os.makedirs(r_dir_val, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".selftest_", suffix=".tmp", dir=r_dir_val)
            try:
                os.write(fd, b"selftest")
            finally:
                os.close(fd)
            with open(tmp_path, "rb") as fh:
                content = fh.read()
            if content != b"selftest":
                raise IOError("self-test readback mismatch")
            result["reports_dir_writable"] = True
        except Exception as exc:
            failures.append(f"reports_dir not writable ({r_dir_val}): {exc!r}")
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    result["ok"] = len(failures) == 0
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    _repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    raise SystemExit(run_self_test())
