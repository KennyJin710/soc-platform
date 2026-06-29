import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from celery import Celery
from core.config import settings

app = Celery("soc_platform")


def _redis_url(db: int) -> str:
    from urllib.parse import urlparse
    base = settings.redis_url
    parsed = urlparse(base)
    return f"{parsed.scheme}://{parsed.netloc}/{db}"


# ── Task routing & priority ────────────────────────────────────────────────

# Route definitions — queue per priority tier
# default queue handles all tasks; priority routing via task_queue argument
# celery worker: --queues=default (all), or --queues=scan_high,scan_normal for dedicated workers

app.conf.update(
    broker_url=_redis_url(settings.REDIS_DB),
    result_backend=_redis_url(settings.REDIS_DB + 1),
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    # ↑ result_expires: 24h for large scan tasks
    result_expires=86400,
    # ↑ worker_prefetch_multiplier=1: worker only picks 1 task at a time
    #    ensures fair distribution and avoids long tasks blocking short ones
    worker_prefetch_multiplier=1,
    # ↑ time limits: soft=2h (SIGTERM → graceful), hard=4h (SIGKILL)
    task_soft_time_limit=7200,
    task_time_limit=14400,
    timezone="Asia/Shanghai",
    enable_utc=True,
    beat_schedule={},
    # ── Concurrency optimization ──
    # Default worker concurrency (override with CLI --concurrency=N)
    # For 4-core server: 8 workers (2x cores) for scan tasks
    worker_max_tasks_per_child=10,  # Restart worker process after 10 tasks to prevent memory leaks
    worker_max_memory_per_child=400_000,  # ~400MB hard limit, auto-restart on breach
    # ── Task priority ──
    task_default_priority=5,  # Default mid priority (0=highest, 9=lowest)
)

# ── Task queue routing (optional — for future multi-worker scaling) ──
app.conf.task_routes = {
    "tasks.run_scan": {"queue": "celery", "priority": 5},
    "tasks.idc_full_scan": {"queue": "celery", "priority": 8},
    "tasks.idc_quick_patrol": {"queue": "celery", "priority": 3},
    "tasks.zombie_reaper": {"queue": "celery", "priority": 9},
    "tasks.sla_check": {"queue": "celery", "priority": 7},
}

app.autodiscover_tasks(["tasks"])


def get_redis():
    import redis
    from urllib.parse import urlparse
    url = settings.redis_url
    parsed = urlparse(url)
    return redis.Redis(
        host=parsed.hostname,
        port=parsed.port,
        db=int(parsed.path.lstrip("/") or 0),
        password=parsed.password,
        decode_responses=True,
    )


# ── Concurrency limiter for scan tasks ─────────────────────────────────────
# Prevents OOM when too many concurrent nmap/masscan processes run

import redis as _redis_lib
from threading import Lock

_scan_semaphore_lock = Lock()

MAX_CONCURRENT_SCANS = 6  # Hard limit based on 4-core / 7.5GB server


def acquire_scan_slot(timeout: int = 120) -> bool:
    """Try to acquire a scan execution slot. Returns True if acquired."""
    r = get_redis()
    key = "scan:concurrent:count"
    current = r.incr(key)
    if current > MAX_CONCURRENT_SCANS:
        r.decr(key)
        return False
    # Set expiry to prevent stale count on crash
    r.expire(key, 14400)  # 4h, matches task_time_limit
    return True


def release_scan_slot():
    """Release a scan execution slot."""
    try:
        r = get_redis()
        key = "scan:concurrent:count"
        count = r.get(key)
        if count and int(count) > 0:
            r.decr(key)
    except Exception:
        pass


def get_concurrent_scans() -> int:
    """Get current number of running scans."""
    r = get_redis()
    count = r.get("scan:concurrent:count")
    return int(count) if count else 0
