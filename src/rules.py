"""Deterministic offline rules engine (strictly 6 pure-Python rules).

Evaluates already-collected telemetry with zero extra subprocesses and zero
network calls.
"""

from dataclasses import dataclass, field
from typing import Any, List, Literal, Mapping

Severity = Literal["info", "warning", "critical"]


@dataclass(frozen=True)
class AdvisoryStep:
    """Read-only user-facing advisory step."""

    title: str
    description: str
    manual_command: str = ""


@dataclass(frozen=True)
class RuleFinding:
    """Normalized finding emitted by a deterministic offline rule."""

    rule_id: str
    severity: Severity
    title: str
    evidence: str
    recommended_actions: List[str] = field(default_factory=list)
    advisory_steps: List[AdvisoryStep] = field(default_factory=list)


def _rule_low_disk_space(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    disks = telemetry.get("disks") or []
    c_drive = None
    for entry in disks:
        mount = str(entry.get("mountpoint") or entry.get("device") or "").upper()
        if mount.startswith("C:"):
            c_drive = entry
            break
    if c_drive is None:
        return []

    free_gib = float(c_drive.get("free_gib", 0.0))
    free_pct = float(c_drive.get("free_percent", 100.0))
    total_gib = float(c_drive.get("total_gib", 0.0))
    evidence = f"C: has {free_gib:.2f} GiB free ({free_pct:.1f}% of {total_gib:.2f} GiB)."

    if free_pct < 5.0 or free_gib < 5.0:
        severity: Severity = "critical"
    elif free_pct < 10.0 or free_gib < 10.0:
        severity = "warning"
    else:
        return []

    return [
        RuleFinding(
            rule_id="low_disk_space",
            severity=severity,
            title="Low free disk space on C:",
            evidence=evidence,
            recommended_actions=["clear_temp_files"],
            advisory_steps=[
                AdvisoryStep(
                    title="Review large files and Disk Cleanup",
                    description="After clearing temporary files, inspect large downloads or unused applications on C:.",
                )
            ],
        )
    ]


def _rule_high_memory_pressure(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    memory = telemetry.get("memory") or {}
    pct = memory.get("percent")
    if not isinstance(pct, (int, float)) or pct < 90.0:
        return []

    top_procs = memory.get("top_ram_processes") or []
    top_summary = ", ".join(
        f"{p.get('name', 'unknown')} ({p.get('memory_mib', 0):.0f} MiB)"
        for p in top_procs[:5]
    )
    evidence = f"RAM usage is {pct:.1f}%."
    if top_summary:
        evidence = f"{evidence} Top RAM consumers: {top_summary}."

    return [
        RuleFinding(
            rule_id="high_memory_pressure",
            severity="warning",
            title="High memory pressure",
            evidence=evidence,
            recommended_actions=[],
            advisory_steps=[
                AdvisoryStep(
                    title="Close memory-heavy applications",
                    description="Review the top RAM consumers listed above and close unnecessary browser tabs or background apps.",
                )
            ],
        )
    ]


def _rule_sustained_cpu_saturation(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    cpu = telemetry.get("cpu") or {}
    start_pct = cpu.get("overall_percent_start")
    end_pct = cpu.get("overall_percent_end")
    if not isinstance(start_pct, (int, float)) or not isinstance(end_pct, (int, float)):
        return []
    if start_pct < 90.0 or end_pct < 90.0:
        return []

    top_procs = cpu.get("top_cpu_processes") or []
    top_summary = ", ".join(
        f"{p.get('name', 'unknown')} ({p.get('cpu_percent', 0):.1f}%)"
        for p in top_procs[:5]
    )
    evidence = f"CPU usage stayed high across scan samples (start: {start_pct:.1f}%, end: {end_pct:.1f}%)."
    if top_summary:
        evidence = f"{evidence} Top CPU consumers: {top_summary}."

    return [
        RuleFinding(
            rule_id="sustained_cpu_saturation",
            severity="warning",
            title="Sustained CPU saturation",
            evidence=evidence,
            recommended_actions=[],
            advisory_steps=[
                AdvisoryStep(
                    title="Inspect busy processes",
                    description="Open Task Manager to confirm whether the top CPU consumers are expected tasks (e.g., updates or indexing).",
                )
            ],
        )
    ]


def _rule_network_dns_failure(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    net = telemetry.get("network") or {}
    if not net:
        return []

    dns_resolved = net.get("dns_resolved")
    dns_host = net.get("dns_probe_host", "dns.google")
    dns_error = net.get("dns_error")
    tcp_probes = net.get("tcp_probes") or {}
    failed_tcp = [
        target for target, info in tcp_probes.items()
        if isinstance(info, Mapping) and not info.get("reachable", False)
    ]

    if dns_resolved is False:
        evidence = f"DNS lookup failed for {dns_host}"
        if dns_error:
            evidence = f"{evidence}: {dns_error}."
        else:
            evidence = f"{evidence}."
        return [
            RuleFinding(
                rule_id="network_dns_failure",
                severity="critical",
                title="DNS resolution failure",
                evidence=evidence,
                recommended_actions=["flush_dns", "reset_winsock"],
                advisory_steps=[
                    AdvisoryStep(
                        title="Check router or DNS settings",
                        description="Verify your network adapter is connected and try flushing DNS before resetting Winsock.",
                    )
                ],
            )
        ]

    if dns_resolved is True and tcp_probes and len(failed_tcp) == len(tcp_probes):
        return [
            RuleFinding(
                rule_id="network_dns_failure",
                severity="info",
                title="Outbound TCP port 53 blocked",
                evidence=(
                    f"DNS resolution for {dns_host} succeeded, but outbound TCP :53 probes failed "
                    f"({', '.join(failed_tcp)}). This is common behind corporate firewalls or captive portals."
                ),
                recommended_actions=[],
                advisory_steps=[
                    AdvisoryStep(
                        title="No Winsock reset recommended",
                        description="System DNS is working; confirm firewall or captive portal policy if outbound connectivity is impaired.",
                    )
                ],
            )
        ]

    return []


def _rule_critical_event_errors(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    ps_batch = telemetry.get("ps_batch")
    if not isinstance(ps_batch, Mapping) or not ps_batch:
        return []

    if "_batch_error" in ps_batch:
        return [
            RuleFinding(
                rule_id="critical_event_errors",
                severity="info",
                title="Event Log check skipped",
                evidence=f"Batched PowerShell collector did not complete: {ps_batch['_batch_error']}",
            )
        ]

    critical_group = ps_batch.get("events_critical_72h")
    if not isinstance(critical_group, Mapping):
        return [
            RuleFinding(
                rule_id="critical_event_errors",
                severity="info",
                title="Event Log check skipped",
                evidence="Critical event log section was missing from the batched collector output.",
            )
        ]

    counts = {}
    errors = []
    for log_name in ("system", "application"):
        section = critical_group.get(log_name)
        if isinstance(section, Mapping) and "_error" in section:
            errors.append(f"{log_name}: {section['_error']}")
        elif isinstance(section, list):
            level1 = [
                ev for ev in section
                if isinstance(ev, Mapping) and int(ev.get("Level", 1)) == 1
            ]
            counts[log_name] = len(level1)
        else:
            counts[log_name] = 0

    total = sum(counts.values())
    if total >= 1:
        evidence = (
            f"Found {total} Critical (Level 1) event(s) in the last 72 h "
            f"(System: {counts.get('system', 0)}, Application: {counts.get('application', 0)})."
        )
        if errors:
            evidence = f"{evidence} Partial read errors: {'; '.join(errors)}."
        return [
            RuleFinding(
                rule_id="critical_event_errors",
                severity="critical",
                title="Recent Critical Windows Event Log errors",
                evidence=evidence,
                recommended_actions=["run_sfc_scan", "run_dism_restorehealth"],
                advisory_steps=[
                    AdvisoryStep(
                        title="Check Event Viewer for details",
                        description="Review System and Application Critical events if SFC/DISM do not resolve the underlying fault.",
                    )
                ],
            )
        ]

    if len(errors) == 2:
        return [
            RuleFinding(
                rule_id="critical_event_errors",
                severity="info",
                title="Event Log check skipped",
                evidence=f"Could not read Critical Event Logs: {'; '.join(errors)}",
            )
        ]

    return []


def _rule_pending_reboot_detected(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    pr = telemetry.get("pending_reboot") or {}
    cbs = bool(pr.get("cbs_reboot_pending"))
    wu = bool(pr.get("wu_reboot_required"))
    renames = pr.get("pending_file_rename_operations") or []
    has_renames = bool(renames)

    if not (cbs or wu or has_renames):
        return []

    if cbs or wu:
        markers = []
        if cbs:
            markers.append(r"CBS\RebootPending")
        if wu:
            markers.append(r"WindowsUpdate\Auto Update\RebootRequired")
        if has_renames:
            markers.append(r"Session Manager\PendingFileRenameOperations")
        return [
            RuleFinding(
                rule_id="pending_reboot_detected",
                severity="warning",
                title="Pending system reboot detected",
                evidence=f"High-confidence reboot markers present: {', '.join(markers)}.",
                recommended_actions=[],
                advisory_steps=[
                    AdvisoryStep(
                        title="Restart Windows before deep repairs",
                        description="Complete pending Windows updates or servicing operations with a reboot before running SFC/DISM.",
                    )
                ],
            )
        ]

    return [
        RuleFinding(
            rule_id="pending_reboot_detected",
            severity="info",
            title="Pending file rename operations detected",
            evidence=(
                r"Session Manager\PendingFileRenameOperations contains "
                f"{len(renames)} non-empty entry/entries (lower-confidence reboot signal)."
            ),
            recommended_actions=[],
            advisory_steps=[
                AdvisoryStep(
                    title="Consider restarting Windows",
                    description="Installer residue can set this key harmlessly; reboot before deep servicing if updates were recently applied.",
                )
            ],
        )
    ]


_RULES = (
    _rule_low_disk_space,
    _rule_high_memory_pressure,
    _rule_sustained_cpu_saturation,
    _rule_network_dns_failure,
    _rule_critical_event_errors,
    _rule_pending_reboot_detected,
)


def evaluate_rules(telemetry: Mapping[str, Any]) -> List[RuleFinding]:
    """Evaluate all 6 deterministic offline rules over collected telemetry."""
    findings: List[RuleFinding] = []
    for rule in _RULES:
        findings.extend(rule(telemetry))
    return findings
