"""Tests for side-effect-free shim import and HTML report escaping/CSP."""

import os
import subprocess
import sys
from types import SimpleNamespace

from src.reporting import CSP_META_TAG, render_diagnostic_report


def test_import_is_side_effect_free(tmp_path):
    fake_local = tmp_path / "localappdata"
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


def test_render_diagnostic_report_escapes_telemetry_and_ai_prose_and_sets_csp():
    malicious_key = '</pre><script>alert("k")</script>'
    malicious_val = '</pre><script>alert("v")</script><img src="\\\\attacker\\share\\x.png">'
    ai_resp = SimpleNamespace(
        summary="<p>Normal analysis</p><iframe src='https://evil'></iframe>",
        root_causes=[],
        advisory_steps=[],
    )
    html_out = render_diagnostic_report(
        {malicious_key: malicious_val},
        "Test problem",
        ai_response=ai_resp,
    )

    assert CSP_META_TAG in html_out
    assert "<script>" not in html_out.lower()
    assert "<iframe" not in html_out.lower()
    assert "&lt;/PRE&gt;&lt;SCRIPT&gt;ALERT(&quot;K&quot;)&lt;/SCRIPT&gt;" in html_out
    assert "&lt;/pre&gt;&lt;script&gt;alert(\\&quot;v\\&quot;)&lt;/script&gt;" in html_out
    assert "&lt;p&gt;Normal analysis&lt;/p&gt;" in html_out
    assert "&lt;img src=" in html_out
