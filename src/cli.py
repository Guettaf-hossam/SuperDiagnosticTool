"""Interactive CLI orchestrator for SuperDiagnosticTool v1.1.0.

Lazily imports ``src.ai`` / ``google.genai`` / ``pydantic`` strictly in online
mode so ``--offline`` and startup paths keep low RAM usage.
"""

import argparse
from datetime import datetime
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
import webbrowser

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

from src.actions import (
    RiskTier,
    build_default_registry,
    terminate_active_process,
)
from src.collectors import collect_all_telemetry
from src.paths import app_dir, is_frozen, logs_dir, reports_dir, user_data_dir
from src.redactor import redact_payload, scrub_secrets
from src.reporting import render_diagnostic_report
from src.rules import AdvisoryStep, RuleFinding, evaluate_rules
from src.safety import (
    AuditLogger,
    DEFAULT_MANUAL_COMMAND_BANNER,
    RestorePointManager,
    annotate_advisory_step,
)
from src.security.credential_vault import CredentialVault
from src.version import APP_DISPLAY_NAME, __version__

console = Console()
logger = logging.getLogger(__name__)


def _configure_logging() -> None:
    level_name = (os.getenv("SDT_LOG_LEVEL") or "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)
    root = logging.getLogger()
    if root.handlers:
        return
    if is_frozen():
        try:
            log_file = os.path.join(logs_dir(create=True), "app.log")
            handler: logging.Handler = logging.FileHandler(log_file, encoding="utf-8")
        except OSError:
            handler = logging.StreamHandler()
    else:
        handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(level)


def _legacy_key_paths() -> Tuple[str, str]:
    return (
        os.path.join(app_dir(), "gemini.key"),
        os.path.join(user_data_dir(create=False), "gemini.key"),
    )


def _resolve_api_key() -> Optional[str]:
    """Resolve Gemini API key or return ``None`` if user chooses Offline Mode."""
    env_key_raw = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    env_key = CredentialVault.normalize_api_key(env_key_raw)
    if env_key_raw and CredentialVault.is_valid_api_key(env_key):
        return env_key
    if env_key_raw:
        console.print("[bold red]GEMINI_API_KEY/GOOGLE_API_KEY env var is invalid.[/bold red]")

    for legacy_path in _legacy_key_paths():
        if os.path.isfile(legacy_path):
            console.print("[dim]Migrating legacy key file to secure vault...[/dim]")
            if CredentialVault.migrate_from_file(legacy_path):
                console.print("[green][OK] Key migrated to Windows Credential Manager.[/green]")

    vault_key = CredentialVault.normalize_api_key(CredentialVault.retrieve())
    if vault_key and CredentialVault.is_valid_api_key(vault_key):
        console.print(f"[dim][OK] Loaded API key from secure vault ({len(vault_key)} chars)[/dim]")
        return vault_key

    console.print(Panel.fit("[bold yellow]Gemini API Key Not Configured[/bold yellow]", border_style="yellow"))
    console.print("[1] Enter Google Gemini API Key")
    console.print("[2] Continue in Offline Mode")
    choice = Prompt.ask("[bold cyan]>[/bold cyan] ", choices=["1", "2"], default="2")
    if choice == "2":
        return None

    while True:
        console.print(
            "\n[bold cyan]Paste your Google Gemini API Key (AQ.... or AIza..., "
            "or press Enter to switch offline):[/bold cyan]"
        )
        raw = input("> ")
        cleaned = CredentialVault.normalize_api_key(raw)
        if not cleaned:
            return None
        if CredentialVault.is_valid_api_key(cleaned):
            if CredentialVault.store(cleaned):
                console.print("[bold green][OK] Key accepted and stored in secure vault.[/bold green]")
            else:
                console.print("[yellow][WARN] Vault write failed. Key accepted for this session only.[/yellow]")
            return cleaned
        console.print(
            f"[bold red][FAIL] Invalid key ({len(cleaned)} chars). "
            "Paste a valid Gemini API key (at least 20 printable characters, no spaces).[/bold red]"
        )


def _reset_api_key() -> Optional[str]:
    CredentialVault.delete()
    for legacy_path in _legacy_key_paths():
        if os.path.isfile(legacy_path):
            try:
                os.remove(legacy_path)
            except OSError as exc:
                console.print(f"[yellow][WARN] Could not remove {legacy_path}: {exc}[/yellow]")
    os.environ.pop("GEMINI_API_KEY", None)
    console.print("[bold green]API Key reset.[/bold green]")
    return _resolve_api_key()


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=f"{APP_DISPLAY_NAME} v{__version__}")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip Gemini API key lookup and cloud calls; run local deterministic rules only.",
    )
    return parser.parse_args(list(argv) if argv is not None else [])


def _collect_proposals(
    ai_response: Optional[Any],
    rule_findings: Sequence[RuleFinding],
) -> List[Tuple[str, str, Dict[str, Any], str]]:
    """Build normalized proposal tuples ``(source, action_id, params, rationale)``."""
    proposals: List[Tuple[str, str, Dict[str, Any], str]] = []
    seen = set()

    if ai_response is not None:
        for act in getattr(ai_response, "simple_actions", ()) or ():
            key = (act.action_id, ())
            if key not in seen:
                seen.add(key)
                proposals.append(("ai", act.action_id, {}, act.rationale))
        for svc_act in getattr(ai_response, "service_restart_actions", ()) or ():
            key = ("restart_safe_service", (("service_name", svc_act.service_name),))
            if key not in seen:
                seen.add(key)
                proposals.append((
                    "ai",
                    "restart_safe_service",
                    {"service_name": svc_act.service_name},
                    svc_act.rationale,
                ))

    for finding in rule_findings:
        for action_id in finding.recommended_actions:
            key = (action_id, ())
            if key not in seen:
                seen.add(key)
                proposals.append(("rule", action_id, {}, finding.title))

    return proposals


def _process_proposals(
    proposals: Sequence[Tuple[str, str, Dict[str, Any], str]],
    registry: Any,
    audit: AuditLogger,
) -> Tuple[List[Dict[str, Any]], List[AdvisoryStep]]:
    """Validate, gate, confirm, execute, and audit proposed actions."""
    action_records: List[Dict[str, Any]] = []
    downgraded_advisories: List[AdvisoryStep] = []

    for source, action_id, params, rationale in proposals:
        ok, reason, cleaned = registry.validate(action_id, params)
        spec = registry.get(action_id)
        risk_tier = spec.risk_tier.value if spec is not None else None
        scrubbed_params = {
            str(k): scrub_secrets(str(v)) for k, v in (params or {}).items()
        }

        if not ok or spec is None:
            audit.log_event(
                source=source,
                action_id=str(action_id),
                params=scrubbed_params,
                risk_tier=risk_tier,
                outcome="rejected",
                rejection_reason=reason,
            )
            action_records.append({
                "action_id": str(action_id),
                "outcome": "rejected",
                "message": reason,
                "reboot_required": False,
            })
            continue

        preview_text = registry.preview(action_id, cleaned)
        console.print(Panel(
            f"[bold]{action_id}[/bold] (tier: {risk_tier}, source: {source})\n"
            f"Reason: {rationale}\n\n{preview_text}",
            title="Proposed Action",
            border_style="cyan",
        ))
        if not Confirm.ask(f"Execute {action_id}?"):
            audit.log_event(
                source=source,
                action_id=action_id,
                params=scrubbed_params,
                risk_tier=risk_tier,
                outcome="cancelled",
                rejection_reason="User declined action.",
            )
            action_records.append({
                "action_id": action_id,
                "outcome": "declined",
                "message": "Declined by user.",
                "reboot_required": False,
            })
            continue

        rp_status = "not_required"
        rp_seq: Optional[int] = None
        rp_ts: Optional[str] = None
        downgrade_reason: Optional[str] = None

        if spec.risk_tier == RiskTier.REQUIRES_RESTORE_POINT:
            console.print("[cyan]> Checking/creating System Restore Point...[/cyan]")
            rp_outcome = RestorePointManager.ensure_restore_point()
            rp_status = rp_outcome.status
            rp_seq = rp_outcome.sequence_number
            rp_ts = rp_outcome.timestamp_utc
            if rp_outcome.status == "downgraded":
                downgrade_reason = rp_outcome.reason
                audit.log_event(
                    source=source,
                    action_id=action_id,
                    params=scrubbed_params,
                    risk_tier=risk_tier,
                    outcome="downgraded",
                    restore_point_status="downgraded",
                    downgrade_reason=downgrade_reason,
                )
                instructions = rp_outcome.instructions or "Enable System Protection and re-run."
                downgraded_advisories.append(AdvisoryStep(
                    title=f"Downgraded action: {action_id}",
                    description=f"{rp_outcome.reason} {instructions}",
                    manual_command="",
                ))
                action_records.append({
                    "action_id": action_id,
                    "outcome": "downgraded",
                    "message": f"Downgraded to advisory: {rp_outcome.reason}",
                    "reboot_required": False,
                })
                console.print(f"[yellow][DOWNGRADED] {action_id}: {rp_outcome.reason}[/yellow]")
                continue

        res = registry.execute(action_id, cleaned)
        outcome_label = "executed" if res.ok else "failed"
        audit.log_event(
            source=source,
            action_id=action_id,
            params=scrubbed_params,
            risk_tier=risk_tier,
            outcome=outcome_label,
            restore_point_status=rp_status,
            sequence_number=rp_seq,
            restore_point_timestamp=rp_ts,
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
        )
        action_records.append({
            "action_id": action_id,
            "outcome": outcome_label,
            "message": res.message,
            "reboot_required": res.reboot_required,
        })
        if res.reboot_required:
            console.print("[bold yellow][REBOOT REQUIRED] Restart Windows to complete this change.[/bold yellow]")

    return action_records, downgraded_advisories


def _print_ai_advisories(ai_response: Any) -> None:
    for step in getattr(ai_response, "advisory_steps", ()) or ():
        tags = annotate_advisory_step(step)
        if step.manual_command:
            console.print(f"[yellow][CAUTION] {DEFAULT_MANUAL_COMMAND_BANNER}[/yellow]")
        if tags:
            console.print(f"[bold red][HIGH-SEVERITY] Pattern(s): {', '.join(tags)}[/bold red]")
        console.print(f"  - {step.title}: {step.description}")
        if step.manual_command:
            console.print(f"    Command: {step.manual_command}")


def _write_report(html_content: str) -> str:
    out_dir = reports_dir(create=True)
    report_file = os.path.join(out_dir, f"Diagnosis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
    with open(report_file, "w", encoding="utf-8") as fh:
        fh.write(html_content)
    return report_file


def _merge_downgraded_advisories(
    ai_response: Optional[Any],
    rule_findings: List[RuleFinding],
    downgraded: Sequence[AdvisoryStep],
) -> Tuple[Optional[Any], List[RuleFinding]]:
    """Attach downgraded restore-point advisories so they render in the report."""
    if not downgraded:
        return ai_response, rule_findings
    if ai_response is not None and hasattr(ai_response, "model_copy"):
        from src.ai.schemas import AdvisoryStep as AiAdvisoryStep

        extra = [
            AiAdvisoryStep(title=s.title, description=s.description, manual_command=s.manual_command)
            for s in downgraded
        ]
        updated = ai_response.model_copy(
            update={"advisory_steps": list(ai_response.advisory_steps) + extra}
        )
        return updated, rule_findings

    updated_rules = list(rule_findings)
    updated_rules.append(RuleFinding(
        rule_id="restore_point_downgrade",
        severity="warning",
        title="Actions downgraded pending System Protection",
        evidence="One or more high-risk actions were not executed because no < 24 h restore point was verified.",
        recommended_actions=[],
        advisory_steps=list(downgraded),
    ))
    return ai_response, updated_rules


def run(argv: Optional[Sequence[str]] = None) -> int:
    """Main interactive CLI entry point."""
    _configure_logging()
    args = _parse_args(argv)
    offline_mode = bool(args.offline)
    audit = AuditLogger()

    try:
        console.print(Panel.fit(
            f"[bold cyan]{APP_DISPLAY_NAME.upper()}[/bold cyan]\n[dim]v{__version__}[/dim]",
            subtitle="Offline Rules" if offline_mode else "Gemini AI + Safe Action Registry",
            border_style="cyan",
        ))

        api_key: Optional[str] = None
        if not offline_mode:
            api_key = _resolve_api_key()
            if api_key is None:
                offline_mode = True
                console.print("[yellow]Running in Offline Mode (local deterministic rules).[/yellow]")

        console.print("\n[bold white]Describe the problem you are facing.[/bold white]")
        user_problem = Prompt.ask("[bold cyan]>[/bold cyan] ", default="General Health Check")

        if offline_mode:
            scan_mode = "complete"
            console.print("[dim]Offline Mode: running Complete System Scan...[/dim]")
        else:
            console.print("\n[bold yellow]Select Scan Mode:[/bold yellow]")
            console.print("[1] Quick Scan (Native Python only)")
            console.print("[2] Deep Scan (Native + batched PS)")
            console.print("[3] Complete System Scan (Full diagnostics)")
            console.print("[4] Update API Key")
            choice = Prompt.ask("[bold cyan]>[/bold cyan] ", choices=["1", "2", "3", "4"], default="3")
            if choice == "4":
                api_key = _reset_api_key()
                if api_key is None:
                    offline_mode = True
                choice = Prompt.ask("[bold cyan]Scan Mode [1/2/3]>[/bold cyan] ", choices=["1", "2", "3"], default="3")
            scan_mode = {"1": "quick", "2": "deep", "3": "complete"}[choice]

        with console.status(f"Collecting telemetry ({scan_mode})...", spinner="dots"):
            telemetry = collect_all_telemetry(scan_mode=scan_mode)

        rule_findings = evaluate_rules(telemetry)
        ai_response: Optional[Any] = None
        fallback_reason: Optional[str] = None

        if not offline_mode and api_key:
            # Lazy import strictly in online mode to keep --offline RAM low.
            from src.ai import FallbackResult, analyze_with_gemini

            red_telemetry, red_problem = redact_payload(telemetry, user_problem)
            with console.status("Analyzing redacted telemetry with Gemini...", spinner="dots"):
                ai_out = analyze_with_gemini(api_key, red_telemetry, red_problem)
            if isinstance(ai_out, FallbackResult):
                fallback_reason = ai_out.reason
                console.print(f"[yellow]Falling back to offline rules: {fallback_reason}[/yellow]")
            else:
                ai_response = ai_out
                _print_ai_advisories(ai_response)

        registry = build_default_registry()
        proposals = _collect_proposals(ai_response, rule_findings)
        action_records, downgraded_advisories = _process_proposals(proposals, registry, audit)
        ai_response, rule_findings = _merge_downgraded_advisories(
            ai_response, rule_findings, downgraded_advisories
        )

        html_content = render_diagnostic_report(
            telemetry,
            user_problem,
            ai_response=ai_response,
            rule_findings=rule_findings,
            action_results=action_records,
            fallback_reason=fallback_reason,
        )
        report_file = _write_report(html_content)
        console.print(Panel(
            f"[bold green]ANALYSIS COMPLETE[/bold green]\n"
            f"Report: [underline]{report_file}[/underline]\n"
            f"Audit log: [dim]{audit.log_path}[/dim]",
            border_style="green",
        ))
        if Confirm.ask("\nOpen detailed diagnostic report?"):
            webbrowser.open(Path(report_file).as_uri())
        return 0
    except KeyboardInterrupt:
        terminate_active_process()
        console.print("\n[yellow]Cancelled by user (exit 130).[/yellow]")
        return 130
    except Exception as exc:
        logger.exception("Unhandled error in CLI")
        console.print(f"[bold red]SYSTEM ERROR:[/bold red] {scrub_secrets(str(exc))}")
        return 1
    finally:
        audit.close()
