"""Structured HTML diagnostic report renderer (zero raw LLM HTML).

Every dynamic value is escaped with ``html.escape(..., quote=True)`` and
secret-scrubbed via ``scrub_secrets()``, protected by a strict CSP meta tag.
"""

from datetime import datetime
import html as html_lib
import json
from typing import Any, Mapping, Optional, Sequence

from src.redactor import scrub_secrets
from src.safety.advisory_guard import DEFAULT_MANUAL_COMMAND_BANNER, annotate_advisory_step
from src.version import APP_DISPLAY_NAME, __version__

CSP_META_TAG = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'none'; base-uri 'none';\">"
)


def _esc(value: Any) -> str:
    return html_lib.escape(scrub_secrets(str(value)), quote=True)


def _get(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _render_advisory_steps(steps: Sequence[Any], *, is_ai: bool) -> str:
    if not steps:
        return ""
    blocks = []
    for step in steps:
        title = _esc(_get(step, "title", "Advisory"))
        desc = _esc(_get(step, "description", ""))
        cmd = str(_get(step, "manual_command", "") or "")
        tags = annotate_advisory_step(step)

        banner_html = ""
        if is_ai and cmd:
            banner_html += (
                f'<div class="caution-banner">{_esc(DEFAULT_MANUAL_COMMAND_BANNER)}</div>'
            )
        if tags:
            banner_html += (
                '<div class="caution-banner caution-high">'
                f'High-severity pattern detected ({_esc(", ".join(tags))}) — inspect carefully before executing.'
                "</div>"
            )

        cmd_html = f'<pre class="cmd-box">{_esc(cmd)}</pre>' if cmd else ""
        blocks.append(
            f'<div class="card"><h4>{title}</h4><p>{desc}</p>{banner_html}{cmd_html}</div>'
        )
    return "".join(blocks)


def render_diagnostic_report(
    data: Mapping[str, Any],
    user_problem: str,
    *,
    ai_response: Optional[Any] = None,
    rule_findings: Sequence[Any] = (),
    action_results: Sequence[Any] = (),
    fallback_reason: Optional[str] = None,
) -> str:
    """Render an HTML diagnostic report with zero raw LLM HTML."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")

    css = """
    :root { --bg: #0d1117; --card: #161b22; --text: #c9d1d9; --accent: #58a6ff; --danger: #f85149; --warn: #d29922; --success: #3fb950; }
    body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 20px; }
    .container { max-width: 1200px; margin: 0 auto; }
    h1 { border-bottom: 2px solid var(--accent); padding-bottom: 10px; color: var(--accent); }
    h2 { color: var(--accent); margin-top: 28px; }
    .privacy-banner { background: rgba(88, 166, 255, 0.12); border-left: 4px solid var(--accent); padding: 12px 16px; margin-bottom: 18px; }
    .reboot-banner { background: rgba(210, 153, 34, 0.15); border-left: 4px solid var(--warn); padding: 12px 16px; margin-bottom: 18px; }
    .caution-banner { background: rgba(210, 153, 34, 0.18); border-left: 4px solid var(--warn); padding: 8px 12px; margin: 8px 0; font-size: 0.9rem; }
    .caution-high { background: rgba(248, 81, 73, 0.18); border-left-color: var(--danger); }
    .problem-box { background: rgba(248, 81, 73, 0.1); border-left: 5px solid var(--danger); padding: 16px; margin-bottom: 24px; }
    .card { background: var(--card); padding: 16px; border-radius: 8px; border: 1px solid #30363d; margin-bottom: 14px; }
    .card h4 { color: var(--success); margin: 0 0 8px 0; }
    .raw-data { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 16px; }
    .data-panel { background: var(--card); padding: 16px; border-radius: 8px; border: 1px solid #30363d; max-height: 320px; overflow-y: auto; }
    .data-panel h4 { color: var(--success); border-bottom: 1px solid #30363d; padding-bottom: 8px; margin-top: 0; }
    pre { white-space: pre-wrap; font-family: 'Consolas', monospace; font-size: 0.85rem; color: #8b949e; margin: 0; }
    .cmd-box { background: #0b0e14; padding: 10px; border-radius: 6px; border: 1px solid #30363d; color: #c9d1d9; }
    .footer { text-align: center; margin-top: 40px; color: #8b949e; font-size: 0.85rem; }
    """

    reboot_needed = any(bool(_get(r, "reboot_required", False)) for r in action_results)
    reboot_html = (
        '<div class="reboot-banner"><strong>Reboot Required:</strong> '
        "One or more completed network resets require a Windows restart to take effect.</div>"
        if reboot_needed
        else ""
    )

    fallback_html = (
        f'<div class="caution-banner">Offline rules fallback active: {_esc(fallback_reason)}</div>'
        if fallback_reason
        else ""
    )

    # AI analysis section (escaped plain text, zero raw HTML)
    if ai_response is not None:
        summary = _esc(_get(ai_response, "summary", ""))
        root_causes = _get(ai_response, "root_causes", ()) or ()
        rc_html = "".join(
            f'<div class="card"><h4>[{_esc(_get(rc, "severity", "info")).upper()}] '
            f'{_esc(_get(rc, "title", ""))}</h4><p>{_esc(_get(rc, "evidence", ""))}</p></div>'
            for rc in root_causes
        )
        advisory_html = _render_advisory_steps(_get(ai_response, "advisory_steps", ()) or (), is_ai=True)
        ai_section = (
            f'<section><h2>Diagnostic Summary</h2><div class="card"><p>{summary}</p></div>'
            f"{rc_html}"
            f"{('<h3>Advisory Steps</h3>' + advisory_html) if advisory_html else ''}</section>"
        )
    else:
        ai_section = (
            '<section><h2>Diagnostic Summary</h2>'
            '<div class="card"><p>No AI analysis generated (offline mode or fallback).</p></div></section>'
        )

    # Offline deterministic rule findings
    rules_html = ""
    if rule_findings:
        items = []
        for finding in rule_findings:
            sev = _esc(_get(finding, "severity", "info")).upper()
            title = _esc(_get(finding, "title", ""))
            rule_id = _esc(_get(finding, "rule_id", ""))
            evidence = _esc(_get(finding, "evidence", ""))
            adv_html = _render_advisory_steps(_get(finding, "advisory_steps", ()) or (), is_ai=False)
            items.append(
                f'<div class="card"><h4>[{sev}] {title} ({rule_id})</h4><p>{evidence}</p>{adv_html}</div>'
            )
        rules_html = f'<section><h2>Local Rule Findings</h2>{"".join(items)}</section>'

    # Action outcomes
    actions_html = ""
    if action_results:
        items = []
        for act in action_results:
            aid = _esc(_get(act, "action_id", "action"))
            outcome = _esc(_get(act, "outcome", "ok" if _get(act, "ok", False) else "failed"))
            msg = _esc(_get(act, "message", ""))
            items.append(f'<div class="card"><h4>{aid} — {outcome}</h4><p>{msg}</p></div>')
        actions_html = f'<section><h2>Actions</h2>{"".join(items)}</section>'

    # Unredacted (secret-scrubbed, escaped) local telemetry panels
    panels = []
    for key, value in data.items():
        safe_key = _esc(str(key).upper())
        formatted = json.dumps(value, indent=2, default=str, ensure_ascii=False)
        panels.append(f'<div class="data-panel"><h4>{safe_key}</h4><pre>{_esc(formatted)}</pre></div>')

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        f"<title>{_esc(APP_DISPLAY_NAME)} | {_esc(timestamp)}</title>\n"
        f"{CSP_META_TAG}\n"
        f"<style>{css}</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="container">\n'
        f"<h1>{_esc(APP_DISPLAY_NAME)} <span>{_esc(timestamp)}</span></h1>\n"
        '<div class="privacy-banner"><strong>Privacy Notice:</strong> '
        "Secrets have been scrubbed, but local paths and device names remain visible in this report. "
        "Review before sharing publicly.</div>\n"
        f"{reboot_html}{fallback_html}"
        f'<div class="problem-box"><h3>REPORTED ISSUE</h3><p>{_esc(user_problem)}</p></div>\n'
        f"{ai_section}{rules_html}{actions_html}"
        '<section><h2>Collected Telemetry</h2><div class="raw-data">'
        f'{"".join(panels)}</div></section>\n'
        f'<div class="footer">Generated by {_esc(APP_DISPLAY_NAME)} v{_esc(__version__)}</div>\n'
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )
