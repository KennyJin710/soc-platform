import uuid
import re
import platform
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel, field_validator
from typing import Optional
from sqlalchemy import text
from sqlalchemy.orm import Session

from core.database import get_db
from core.rbac import require_role, require_admin
from core.audit import add_audit_log
from core.auth import hash_password
from models.models import User, AuditLog

router = APIRouter(tags=["system"])


@router.get("/info")
def system_info(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    from datetime import datetime, timedelta, timezone
    _BJT = timezone(timedelta(hours=8))
    from psutil import boot_time as _bt
    uptime_seconds = int(datetime.now(_BJT).timestamp() - _bt())
    days, rem = divmod(uptime_seconds, 86400)
    hours, mins = divmod(rem, 3600)
    uptime_str = f"{days}d {hours}h {mins}m"
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        pass
    import socket
    return {
        "name": "SecOps Platform",
        "version": "5.0.0",
        "api_version": "v1",
        "rbac_roles": [
            {"name": "viewer", "level": 1, "description": "Read-only access to dashboards and reports"},
            {"name": "security_auditor", "level": 2, "description": "Read-only + audit logs"},
            {"name": "security_analyst", "level": 3, "description": "Execute scans, manage vulnerabilities, manage assets"},
            {"name": "security_admin", "level": 4, "description": "Full control including user and system management"},
        ],
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "platform": platform.platform(),
        "hostname": socket.gethostname(),
        "uptime": uptime_str,
        "db_status": "healthy" if db_ok else "unhealthy",
    }


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    try:
        from sqlalchemy import text; db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception:
        db_status = "error"
    return {"status": "ok" if db_status == "ok" else "degraded", "database": db_status}


class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "viewer"
    display_name: str = ""
    email: str = ""

    @staticmethod
    def valid_roles():
        return ("viewer", "security_auditor", "security_analyst", "security_admin")

    @field_validator("role")
    @classmethod
    def validate_role(cls, v):
        if v not in UserCreate.valid_roles():
            raise ValueError(f"Invalid role. Must be one of: {UserCreate.valid_roles()}")
        return v


class UserUpdate(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v):
        if v is not None and v not in ("viewer", "security_auditor", "security_analyst", "security_admin"):
            raise ValueError("Invalid role")
        return v


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(require_admin())):
    users = db.query(User).all()
    return [
        {"id": u.id, "username": u.username, "role": u.role, "display_name": u.display_name,
         "email": u.email, "is_active": u.is_active, "failed_login": u.failed_login,
         "locked_until": u.locked_until.isoformat() if u.locked_until else None,
         "created_at": u.created_at.isoformat() if u.created_at else None}
        for u in users
    ]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    req: UserCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    existing = db.query(User).filter(User.username == req.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already exists")
    from core.password_policy import validate_password
    validate_password(req.password, username=req.username)
    user = User(
        id=str(uuid.uuid4()), username=req.username,
        password_hash=hash_password(req.password), role=req.role,
        display_name=req.display_name, email=req.email,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    add_audit_log(db, current_user.username, "create", "user", user.id, ip_address=request.client.host)
    return {"id": user.id, "username": user.username, "role": user.role}


@router.put("/{user_id}/toggle")
def toggle_user(
    user_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        user = db.query(User).filter(User.username == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.is_active = not user.is_active
    db.commit()
    add_audit_log(db, current_user.username, "toggle", "user", user.id, ip_address=request.client.host)
    return {"id": user.id, "username": user.username, "is_active": user.is_active}


@router.put("/{user_id}")
def update_user(
    user_id: str, req: UserUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        user = db.query(User).filter(User.username == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    # Block self-role-change: no user may modify their own role
    if req.role is not None and user.id == current_user.id:
        raise HTTPException(status_code=403, detail="Cannot change your own role")
    # Role change: audit old_role → new_role
    if req.role is not None and req.role != user.role:
        add_audit_log(
            db, current_user.username, "role_change", "user", user.id,
            detail={"old_role": user.role, "new_role": req.role, "target_user": user.username},
            ip_address=request.client.host,
        )
        # Last-admin protection: prevent demoting/removing the last security_admin
        if user.role == "security_admin" and req.role != "security_admin":
            admin_count = db.query(User).filter(
                User.role == "security_admin", User.is_active == True, User.id != user.id
            ).count()
            if admin_count == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot demote the last active security_admin",
                )
    if req.password:
        from core.password_policy import validate_password
        validate_password(req.password, username=user.username)
        user.password_hash = hash_password(req.password)
    for k, v in req.model_dump(exclude={"password"}, exclude_unset=True).items():
        setattr(user, k, v)
    db.commit()
    add_audit_log(db, current_user.username, "update", "user", user.id, ip_address=request.client.host)
    return {"id": user.id, "username": user.username, "role": user.role, "is_active": user.is_active}


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        # Try lookup by username as fallback
        user = db.query(User).filter(User.username == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "user", user_id, ip_address=request.client.host)


@router.get("/audit-logs")
def list_audit_logs(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    username: Optional[str] = None, action: Optional[str] = None,
    db: Session = Depends(get_db), _: User = Depends(require_admin()),
):
    q = db.query(AuditLog)
    if username:
        q = q.filter(AuditLog.username == username)
    if action:
        q = q.filter(AuditLog.action == action)
    total = q.count()
    items = q.order_by(AuditLog.timestamp.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "items": [
            {"id": l.id, "timestamp": l.timestamp.isoformat(), "username": l.username,
             "action": l.action, "resource_type": l.resource_type, "resource_id": l.resource_id,
             "detail": l.detail, "ip_address": _mask_ip(l.ip_address), "hash": l.hash}
            for l in items
        ],
        "total": total, "page": page, "page_size": page_size,
    }


def _mask_ip(ip: str) -> str:
    """Mask IP address for privacy: 192.168.1.100 → 192.168.1.*"""
    if not ip:
        return ip
    # IPv4
    match = re.match(r'^(\d+\.\d+\.\d+)\.\d+$', ip)
    if match:
        return f"{match.group(1)}.*"
    # IPv6 or other
    if ':' in ip:
        parts = ip.split(':')
        if len(parts) > 2:
            return ':'.join(parts[:3]) + ':****'
    return ip[:max(3, len(ip)//2)] + "*" * 4
