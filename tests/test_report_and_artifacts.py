"""Tests for HTML report hardening, side-effect-free import, and read-only artifacts."""

import os
import re
import stat
import subprocess
import sys
import pytest

import super_diagnose_v2


EXPECTED_CSP = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'none'; base-uri 'none';\">"
)


@pytest.fixture
def writable_tmp_path(tmp_path):
    """Yield tmp_path and restore write permissions on teardown for Windows cleanup."""
    try:
        yield tmp_path
    finally:
        for root, dirs, files in os.walk(tmp_path):
            for name in files:
                full = os.path.join(root, name)
                try:
                    os.chmod(full, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
            for name in dirs:
                full = os.path.join(root, name)
                try:
                    os.chmod(full, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass


def test_import_is_side_effect_free(writable_tmp_path):
    fake_local = writable_tmp_path / "localappdata"
    fake_local.mkdir()
    env = os.environ.copy()
    env["LOCALAPPDATA"] = str(fake_local)

    proc = subprocess.run(
        [sys.executable, "-c", "import super_diagnose_v2; print('ok')"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"
    assert list(fake_local.iterdir()) == []


def test_generate_super_html_escapes_telemetry_and_sets_csp():
    malicious_key = '</pre><script>alert("k")</script>'
    malicious_val = '</pre><script>alert("v")</script><img src="\\\\attacker\\share\\x.png">'
    html_out = super_diagnose_v2.generate_super_html(
        {malicious_key: malicious_val},
        "<p>Normal analysis</p>",
        "Test problem",
    )

    assert EXPECTED_CSP in html_out
    assert "<script>" not in html_out.lower()
    assert "&lt;/PRE&gt;&lt;SCRIPT&gt;ALERT(&quot;K&quot;)&lt;/SCRIPT&gt;" in html_out
    assert r"&lt;/pre&gt;&lt;script&gt;alert(\v\)&lt;/script&gt;" in html_out
    assert "&lt;img src=" in html_out


def test_save_readonly_script_creates_collision_safe_readonly_txt(writable_tmp_path):
    target_dir = writable_tmp_path / "nested_reports"
    content = "Write-Output 'café ✓'"

    path1 = super_diagnose_v2._save_readonly_script(str(target_dir), "remediation_BLOCKED", content)
    path2 = super_diagnose_v2._save_readonly_script(str(target_dir), "remediation_BLOCKED", content)

    assert path1 != path2
    for p in (path1, path2):
        name = os.path.basename(p)
        assert re.match(r"^remediation_BLOCKED_\d{8}_\d{6}_[0-9a-f]{6}\.txt$", name), name
        assert not name.lower().endswith(".ps1")
        with open(p, "r", encoding="utf-8") as fh:
            assert fh.read() == content
        mode = os.stat(p).st_mode
        assert (mode & stat.S_IWRITE) == 0, f"Expected read-only file mode, got {oct(mode)}"
