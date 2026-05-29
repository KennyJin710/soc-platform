"""Lightweight Prometheus-format metrics — no external dependency."""

import time
import threading
from collections import Counter
from typing import Optional

from core.config import settings

# ── Internal metric store ──────────────────────────────────────────────────

_lock = threading.Lock()
_counters: dict[str, float] = {}
_gauges: dict[str, float] = {}
_histories: dict[str, list[float]] = {}  # bucket for histogram-style tracking


def _ensure_counter(name: str) -> None:
    if name not in _counters:
        _counters[name] = 0.0


def _ensure_gauge(name: str) -> None:
    if name not in _gauges:
        _gauges[name] = 0.0


# ── Public helpers ─────────────────────────────────────────────────────────

def inc_counter(name: str, value: float = 1.0, labels: Optional[dict] = None) -> None:
    """Increment a counter metric."""
    key = _labelled_name(name, labels)
    with _lock:
        _ensure_counter(key)
        _counters[key] += value


def set_gauge(name: str, value: float, labels: Optional[dict] = None) -> None:
    """Set a gauge metric."""
    key = _labelled_name(name, labels)
    with _lock:
        _gauges[key] = value


def observe(name: str, value: float) -> None:
    """Record an observation for histogram-style tracking."""
    with _lock:
        _histories.setdefault(name, []).append(value)


def _labelled_name(name: str, labels: Optional[dict]) -> str:
    if not labels:
        return name
    pairs = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    return f'{name}{{{pairs}}}'


# ── Render Prometheus text ──────────────────────────────────────────────────

_START_TIME = time.time()


def render_metrics() -> str:
    """Return the full metrics blob in Prometheus exposition format."""
    lines: list[str] = []
    lines.append("# HELP secops_api_requests_total Total API requests")
    lines.append("# TYPE secops_api_requests_total counter")
    with _lock:
        for k, v in _counters.items():
            lines.append(f"{k} {v}")

    lines.append("")
    lines.append("# HELP secops_active_users Number of active users")
    lines.append("# TYPE secops_active_users gauge")
    with _lock:
        for k, v in _gauges.items():
            lines.append(f"{k} {v}")

    lines.append("")
    lines.append("# HELP secops_scan_tasks_total Total scan tasks")
    lines.append("# TYPE secops_scan_tasks_total counter")

    lines.append("")
    lines.append(f'secops_process_uptime_seconds {time.time() - _START_TIME:.0f}')
    return "\n".join(lines) + "\n"
