"""Declarative action registry, 8-action catalog, and subprocess utilities."""

from .catalog import ALLOWED_SERVICES, AllowedService, SimpleActionId, build_default_registry
from .process import SubprocessResult, run_cancellable_subprocess, terminate_active_process
from .registry import ActionRegistry, ActionResult, ActionSpec, RiskTier

__all__ = [
    "ALLOWED_SERVICES",
    "ActionRegistry",
    "ActionResult",
    "ActionSpec",
    "AllowedService",
    "RiskTier",
    "SimpleActionId",
    "SubprocessResult",
    "build_default_registry",
    "run_cancellable_subprocess",
    "terminate_active_process",
]
