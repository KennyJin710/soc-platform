import time
import logging
import threading

logger = logging.getLogger(__name__)

_fallback_blacklist: dict[str, float] = {}
_fallback_lock = threading.Lock()
_fallback_user_revoked: dict[str, float] = {}


def _get_redis():
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        r.ping()
        return r
    except Exception:
        logger.warning("Redis unavailable, using in-memory token blacklist fallback")
        return None


def blacklist_token(token: str):
    import jwt
    try:
        payload = jwt.decode(token, options={"verify_signature": False})
        key = payload.get("jti", token)
        sub = payload.get("sub")
        exp = payload.get("exp", time.time() + 86400)
    except Exception:
        key = token
        sub = None
        exp = time.time() + 86400

    r = _get_redis()
    if r:
        ttl = max(0, int(exp - time.time()))
        r.sadd("token_blacklist", key)
        if ttl > 0:
            r.expire("token_blacklist", ttl)
    else:
        with _fallback_lock:
            _fallback_blacklist[key] = exp


def blacklist_all_user_tokens(user_id: str):
    """Invalidate all tokens issued to a user (except current session if provided).
    Adds a user-level revocation timestamp that is checked during token validation."""
    r = _get_redis()
    cutoff = time.time()
    if r:
        r.hset("user_token_revoked", user_id, str(cutoff))
    else:
        with _fallback_lock:
            _fallback_user_revoked[user_id] = cutoff


def is_user_token_revoked(user_id: str, token_iat: float) -> bool:
    """Check if a token was issued before the user's tokens were revoked."""
    r = _get_redis()
    if r:
        cutoff_str = r.hget("user_token_revoked", user_id)
        if cutoff_str:
            return token_iat < float(cutoff_str)
    else:
        with _fallback_lock:
            revoked = _fallback_user_revoked.get(user_id)
            if revoked:
                return token_iat < revoked
    return False


def is_blacklisted(token: str) -> bool:
    now = time.time()
    r = _get_redis()
    if r:
        try:
            import jwt
            payload = jwt.decode(token, options={"verify_signature": False})
            key = payload.get("jti", token)
        except Exception:
            key = token
        return bool(r.sismember("token_blacklist", key))
    else:
        with _fallback_lock:
            expired_keys = [k for k, v in _fallback_blacklist.items() if v <= now]
            for k in expired_keys:
                del _fallback_blacklist[k]
            try:
                import jwt
                payload = jwt.decode(token, options={"verify_signature": False})
                key = payload.get("jti", token)
            except Exception:
                key = token
            return key in _fallback_blacklist
