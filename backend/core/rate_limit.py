import time
import logging
from collections import defaultdict
from fastapi import HTTPException, status, Request

logger = logging.getLogger(__name__)

_fallback_attempts: dict[str, list[float]] = defaultdict(list)


def _get_redis():
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        r.ping()
        return r
    except Exception:
        logger.warning("Redis unavailable, using in-memory rate limit fallback")
        return None


def _check_redis(key: str, max_requests: int, window: int) -> bool:
    r = _get_redis()
    if not r:
        return _check_fallback(key, max_requests, window)
    now = time.time()
    window_start = now - window
    r.zremrangebyscore(key, "-inf", window_start)
    count = r.zcard(key)
    if count >= max_requests:
        return True
    r.zadd(key, {str(now): now})
    r.expire(key, window)
    return False


def _check_fallback(key: str, max_requests: int, window: int) -> bool:
    now = time.time()
    _fallback_attempts[key] = [t for t in _fallback_attempts[key] if now - t < window]
    if len(_fallback_attempts[key]) >= max_requests:
        return True
    _fallback_attempts[key].append(now)
    return False


def check_rate_limit(request: Request, key: str, max_requests: int, window: int, login: bool = False):
    if getattr(check_rate_limit, "_disabled", False):
        return
    limited = _check_redis(key, max_requests, window)
    if limited:
        if login:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")


# ── Rate Limit Configuration ───────────────────────────────────────
# Login: 15 attempts per 5 minutes per IP
LOGIN_MAX = 15
LOGIN_WINDOW = 300

# General API: 300 requests per minute per IP
API_MAX = 300
API_WINDOW = 60

# Write API (POST/PUT/DELETE/PATCH): 60 per minute per IP
WRITE_MAX = 60
WRITE_WINDOW = 60

# Password change: 5 per hour per user
PASSWORD_CHANGE_MAX = 5
PASSWORD_CHANGE_WINDOW = 3600

# ── Default rate limit key functions ────────────────────────────────────


def login_rate_limit(request: Request):
    key = f"rate_limit:login:{request.client.host}"
    check_rate_limit(request, key, LOGIN_MAX, LOGIN_WINDOW, login=True)


def api_rate_limit(request: Request):
    key = f"rate_limit:api:{request.client.host}"
    check_rate_limit(request, key, API_MAX, API_WINDOW)


def write_rate_limit(request: Request):
    """Stricter rate limit for write operations."""
    key = f"rate_limit:write:{request.client.host}"
    check_rate_limit(request, key, WRITE_MAX, WRITE_WINDOW)


def password_rate_limit(user_id: str):
    """Factory for per-user password change limiting."""
    def _check(request: Request):
        key = f"rate_limit:pwd:{user_id}"
        check_rate_limit(request, key, PASSWORD_CHANGE_MAX, PASSWORD_CHANGE_WINDOW)
    return _check
