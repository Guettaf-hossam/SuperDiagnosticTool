"""Telemetry collectors package (native Python + single batched PS 5.1 call)."""

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict

from .native import collect_native_telemetry, finish_cpu_sampling, prime_cpu_sampling
from .ps_batch import build_ps_batch_script, collect_ps_batch


def collect_all_telemetry(scan_mode: str = "complete", ps_timeout_s: float = 15.0) -> Dict[str, Any]:
    """Collect native telemetry and (for deep/complete) 1 batched PS 5.1 call."""
    mode = scan_mode.lower().strip()
    cpu_start = prime_cpu_sampling()

    if mode == "quick":
        native_data = collect_native_telemetry(cpu_start_sample=cpu_start)
        native_data["ps_batch"] = {}
        return native_data

    with ThreadPoolExecutor(max_workers=2) as executor:
        ps_future = executor.submit(collect_ps_batch, mode, ps_timeout_s)
        native_data = collect_native_telemetry(cpu_start_sample=cpu_start)
        ps_data = ps_future.result()

    native_data["ps_batch"] = ps_data
    return native_data


__all__ = [
    "build_ps_batch_script",
    "collect_all_telemetry",
    "collect_native_telemetry",
    "collect_ps_batch",
    "finish_cpu_sampling",
    "prime_cpu_sampling",
]
