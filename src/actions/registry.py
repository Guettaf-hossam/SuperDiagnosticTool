"""Declarative action registry primitives and validation dispatcher."""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple


class RiskTier(str, Enum):
    """Risk classification for pre-audited remediation actions."""

    REVERSIBLE = "reversible"
    REQUIRES_RESTORE_POINT = "requires_restore_point"


@dataclass(frozen=True)
class ActionResult:
    """Normalized outcome of executing a catalog action."""

    ok: bool
    exit_code: Optional[int]
    stdout: str
    stderr: str
    duration_ms: int
    reboot_required: bool = False
    message: str = ""


@dataclass(frozen=True)
class ActionSpec:
    """Declarative specification for one pre-audited action."""

    action_id: str
    risk_tier: RiskTier
    timeout_s: float
    validate_params: Callable[[Mapping[str, Any]], Tuple[bool, str, Dict[str, Any]]]
    preview: Callable[[Mapping[str, Any]], str]
    execute: Callable[[Mapping[str, Any]], ActionResult]


class ActionRegistry:
    """Registry that validates, previews, and executes only registered actions."""

    def __init__(self) -> None:
        self._specs: Dict[str, ActionSpec] = {}

    def register(self, spec: ActionSpec) -> None:
        if spec.action_id in self._specs:
            raise ValueError(f"Duplicate action_id: {spec.action_id}")
        self._specs[spec.action_id] = spec

    def get(self, action_id: str) -> Optional[ActionSpec]:
        return self._specs.get(action_id)

    def list_action_ids(self) -> List[str]:
        return sorted(self._specs.keys())

    def validate(
        self,
        action_id: str,
        params: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Validate action existence and parameters before confirmation."""
        spec = self._specs.get(action_id)
        if spec is None:
            return False, f"Unknown action_id: {action_id!r}", {}
        raw_params = dict(params) if params is not None else {}
        return spec.validate_params(raw_params)

    def preview(self, action_id: str, params: Optional[Mapping[str, Any]] = None) -> str:
        """Return deterministic human-readable preview text for a valid action."""
        ok, reason, cleaned = self.validate(action_id, params)
        if not ok:
            raise ValueError(reason)
        return self._specs[action_id].preview(cleaned)

    def execute(self, action_id: str, params: Optional[Mapping[str, Any]] = None) -> ActionResult:
        """Validate and execute a registered action (never arbitrary commands)."""
        ok, reason, cleaned = self.validate(action_id, params)
        if not ok:
            return ActionResult(
                ok=False,
                exit_code=None,
                stdout="",
                stderr=reason,
                duration_ms=0,
                reboot_required=False,
                message=f"Rejected: {reason}",
            )
        return self._specs[action_id].execute(cleaned)
