"""Google GenAI (``google-genai``) integration package."""

from .gemini_client import (
    DEFAULT_GEMINI_MODEL,
    FallbackResult,
    analyze_with_gemini,
    build_diagnostic_prompt,
    build_generation_config,
    resolve_gemini_model,
)
from .schemas import (
    AdvisoryStep,
    DiagnosticResponse,
    RootCause,
    ServiceRestartAction,
    SimpleAction,
)

__all__ = [
    "AdvisoryStep",
    "DEFAULT_GEMINI_MODEL",
    "DiagnosticResponse",
    "FallbackResult",
    "RootCause",
    "ServiceRestartAction",
    "SimpleAction",
    "analyze_with_gemini",
    "build_diagnostic_prompt",
    "build_generation_config",
    "resolve_gemini_model",
]
