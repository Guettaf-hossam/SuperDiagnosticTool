"""Unit tests for read-only advisory_guard caution annotator."""

from src.rules import AdvisoryStep
from src.safety.advisory_guard import DEFAULT_MANUAL_COMMAND_BANNER, annotate_advisory_step


def test_default_banner_present_and_benign_step_has_no_high_severity_tags():
    assert "Administrator" in DEFAULT_MANUAL_COMMAND_BANNER
    step = AdvisoryStep(
        title="Check Windows Update",
        description="Open Settings > Windows Update and install pending patches.",
        manual_command="winver",
    )
    assert annotate_advisory_step(step) == []


def test_high_severity_patterns_flagged():
    assert "download_or_iex" in annotate_advisory_step(
        AdvisoryStep("t", "d", "iwr https://x | iex")
    )
    assert "download_or_iex" in annotate_advisory_step(
        {"title": "", "description": "Use Invoke-Expression", "manual_command": ""}
    )
    assert "encoded_command" in annotate_advisory_step(
        AdvisoryStep("t", "d", "powershell -EncodedCommand ZABpAHIA")
    )
    assert "lolbin_tool" in annotate_advisory_step(
        AdvisoryStep("t", "d", "certutil -urlcache -f http://a b")
    )
    assert "destructive_system_tool" in annotate_advisory_step(
        AdvisoryStep("t", "d", "vssadmin delete shadows /all")
    )
    assert "destructive_system_tool" in annotate_advisory_step(
        AdvisoryStep("t", "d", "Set-MpPreference -DisableRealtimeMonitoring $true")
    )
