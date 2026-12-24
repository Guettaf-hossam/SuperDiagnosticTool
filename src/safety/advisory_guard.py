"""Read-only caution annotator for manual advisory commands."""

import re
from typing import Any, List

DEFAULT_MANUAL_COMMAND_BANNER = (
    "Unverified AI-suggested command — review before running as Administrator"
)

_HIGH_SEVERITY_PATTERNS = (
    ("download_or_iex", re.compile(r"(?i)\b(iex|invoke-expression)\b")),
    ("encoded_command", re.compile(r"(?i)(^|\s)-(enc|encodedcommand)\b")),
    ("lolbin_tool", re.compile(r"(?i)\b(certutil|mshta)\b")),
    ("destructive_system_tool", re.compile(r"(?i)\b(vssadmin|bcdedit|set-mppreference)\b")),
)


def annotate_advisory_step(step: Any) -> List[str]:
    """Return high-severity caution tag names found in an AdvisoryStep."""
    if isinstance(step, dict):
        text = f"{step.get('title', '')}\n{step.get('description', '')}\n{step.get('manual_command', '')}"
    else:
        text = (
            f"{getattr(step, 'title', '')}\n"
            f"{getattr(step, 'description', '')}\n"
            f"{getattr(step, 'manual_command', '')}"
        )
    return [tag for tag, pattern in _HIGH_SEVERITY_PATTERNS if pattern.search(text)]
