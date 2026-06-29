"""Redis 缓存工具 — 为高频只读查询提供缓存层"""
import json
import hashlib
import logging
from typing import Optional, Any, Callable
from functools import wraps

logger = logging.getLogger(__name__)


def _get_redis():
    """延迟导入避免循环依赖"""
    from core.database import get_redis_client
    return get_redis_client()


def cache_key(prefix: str, *args, **kwargs) -> str:
    """生成缓存 key"""
    raw = ":".join(str(a) for a in args) + ":" + json.dumps(kwargs, sort_keys=True, default=str)
    hash_val = hashlib.md5(raw.encode()).hexdigest()[:12]
    return f"cache:{prefix}:{hash_val}"


def cached(prefix: str, ttl: int = 300, key_prefix: str = ""):
    """
    缓存装饰器
    :param prefix: 缓存 key 前缀（如 'dashboard:stats'）
    :param ttl: 缓存过期时间（秒），默认 5 分钟
    :param key_prefix: 额外的 key 前缀
    """
    def decorator(func: Callable):
        @wraps(func)
        def wrapper(*args, **kwargs):
            r = _get_redis()
            # 生成缓存 key（排除 db session 等不可序列化参数）
            cache_args = []
            for a in args:
                if not hasattr(a, 'execute'):  # 排除 SQLAlchemy session
                    cache_args.append(str(a))
            key = cache_key(prefix, key_prefix, *cache_args, **kwargs)

            try:
                cached_val = r.get(key)
                if cached_val:
                    return json.loads(cached_val)
            except Exception as e:
                logger.warning("Cache get failed for %s: %s", key, e)

            result = func(*args, **kwargs)

            try:
                r.setex(key, ttl, json.dumps(result, default=str))
            except Exception as e:
                logger.warning("Cache set failed for %s: %s", key, e)

            return result
        return wrapper
    return decorator


def invalidate_cache(prefix: str, pattern: str = "*"):
    """清除匹配前缀的所有缓存"""
    r = _get_redis()
    try:
        keys = r.keys(f"cache:{prefix}:{pattern}")
        if keys:
            r.delete(*keys)
            logger.info("Invalidated %d cache keys for %s", len(keys), prefix)
    except Exception as e:
        logger.warning("Cache invalidation failed for %s: %s", prefix, e)


def warm_cache(key: str, value: Any, ttl: int = 300):
    """预热缓存"""
    r = _get_redis()
    try:
        r.setex(key, ttl, json.dumps(value, default=str))
    except Exception as e:
        logger.warning("Cache warm failed for %s: %s", key, e)
