import hashlib
import json
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from sqlalchemy.orm import Session
import uuid

from models.models import AuditLog

_last_hash = ""


def _compute_hash(data: str, prev_hash: str) -> str:
    return hashlib.sha256(f"{prev_hash}:{data}".encode()).hexdigest()


def get_last_hash(db: Session) -> str:
    global _last_hash
    if not _last_hash:
        last = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).first()
        _last_hash = last.hash if last else ""
    return _last_hash


def add_audit_log(
    db: Session,
    username: str,
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    detail: dict = None,
    ip_address: str = "",
):
    global _last_hash
    data = json.dumps(
        {"username": username, "action": action, "resource_type": resource_type, "resource_id": resource_id},
        sort_keys=True,
    )
    entry_hash = _compute_hash(data, _last_hash)
    log = AuditLog(
        id=str(uuid.uuid4()),
        timestamp=datetime.now(_BJT),
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        detail=json.dumps(detail or {}),
        ip_address=ip_address,
        hash=entry_hash,
    )
    db.add(log)
    db.commit()
    _last_hash = entry_hash
    return log
