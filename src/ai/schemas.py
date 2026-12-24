"""Split-field Pydantic schemas for Gemini structured JSON output.

Imports ``SimpleActionId`` and ``AllowedService`` from ``src.actions.catalog``
as the single source of truth. Kept strictly 100% OpenAPI 3.0 compatible (no
nullable ``Literal`` / ``anyOf`` enums).
"""

from typing import List, Literal

from pydantic import BaseModel, ConfigDict

from src.actions.catalog import AllowedService, SimpleActionId

Severity = Literal["info", "warning", "critical"]


class RootCause(BaseModel):
    """Structured diagnostic finding identified by Gemini."""

    model_config = ConfigDict(extra="forbid")

    title: str
    severity: Severity
    evidence: str


class SimpleAction(BaseModel):
    """Parameter-free action proposed from the 7-action simple allowlist."""

    model_config = ConfigDict(extra="forbid")

    action_id: SimpleActionId
    rationale: str


class ServiceRestartAction(BaseModel):
    """Service restart action constrained to the 7-service allowlist."""

    model_config = ConfigDict(extra="forbid")

    service_name: AllowedService
    rationale: str


class AdvisoryStep(BaseModel):
    """Read-only user guidance step (never auto-executed)."""

    model_config = ConfigDict(extra="forbid")

    title: str
    description: str
    manual_command: str = ""


class DiagnosticResponse(BaseModel):
    """Top-level structured response schema returned by Gemini."""

    model_config = ConfigDict(extra="forbid")

    summary: str
    root_causes: List[RootCause]
    simple_actions: List[SimpleAction]
    service_restart_actions: List[ServiceRestartAction]
    advisory_steps: List[AdvisoryStep]
