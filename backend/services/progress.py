import json
import logging
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))

logger = logging.getLogger(__name__)


def publish_progress(task_id: str, status: str, progress: int, extra: dict = None):
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        entry = {
            "task_id": task_id,
            "status": status,
            "progress": progress,
            "updated_at": datetime.now(_BJT).isoformat(),
        }
        if extra:
            entry.update(extra)
        r.publish(f"scan:{task_id}:progress", json.dumps(entry))
        r.setex(f"scan:{task_id}:last_progress", 3600, json.dumps(entry))
    except Exception as e:
        logger.warning("Redis publish failed, progress not pushed: %s", e)


def get_progress(task_id: str) -> dict | None:
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        data = r.get(f"scan:{task_id}:last_progress")
        if data:
            return json.loads(data)
    except Exception as e:
        logger.warning("Redis get failed: %s", e)
    return None


def subscribe_progress(task_id: str):
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        pubsub = r.pubsub()
        pubsub.subscribe(f"scan:{task_id}:progress")
        return pubsub
    except Exception as e:
        logger.warning("Redis subscribe failed: %s", e)
        return None


def unsubscribe_progress(pubsub):
    if pubsub:
        try:
            pubsub.unsubscribe()
            pubsub.close()
        except Exception:
            pass


def append_log(task_id: str, message: str, level: str = "info"):
    """追加扫描日志条目到 Redis List，保留最近 200 条"""
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        entry = {
            "time": datetime.now(_BJT).isoformat(),
            "level": level,
            "message": message,
        }
        r.rpush(f"scan:{task_id}:logs", json.dumps(entry))
        r.ltrim(f"scan:{task_id}:logs", -200, -1)  # 保留最近 200 条
        r.expire(f"scan:{task_id}:logs", 86400)    # 24h 过期
    except Exception as e:
        logger.warning("Redis append log failed: %s", e)


def get_logs(task_id: str, limit: int = 50) -> list:
    """获取扫描日志"""
    try:
        from tasks.celery_app import get_redis
        r = get_redis()
        raw = r.lrange(f"scan:{task_id}:logs", -limit, -1)
        return [json.loads(item) for item in raw]
    except Exception as e:
        logger.warning("Redis get logs failed: %s", e)
        return []
