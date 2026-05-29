"""统一时间工具 — 全部使用北京时间 (UTC+8)"""
from datetime import datetime, timezone, timedelta

# 北京时区
BJT = timezone(timedelta(hours=8))

def now() -> datetime:
    """返回当前北京时间 (aware datetime)"""
    return datetime.now(BJT)
