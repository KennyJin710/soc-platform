from functools import wraps
from fastapi import HTTPException, status, Request, Depends
from core.auth import get_current_user
from core.config import SECRET_KEY
from core.database import get_db, SessionLocal
from services.token_blacklist import is_blacklisted
from typing import Optional
from models.models import User

# RBAC Role Hierarchy — higher number = more privileges
#   1: viewer          — read-only dashboards and reports
#   2: security_auditor — read-only + audit logs
#   3: security_analyst— read + execute scans, manage vulns, assign tasks
#   4: security_admin  — full control including user management
ROLE_HIERARCHY = {
    "viewer": 1,
    "security_auditor": 2,
    "security_analyst": 3,
    "security_admin": 4,
    "super_admin": 5,
}

# Roles allowed to perform write operations (POST/PUT/DELETE/PATCH)
WRITE_ROLES = {"security_analyst", "security_admin", "super_admin"}

# Admin-only operations (user management, system config, global settings)
ADMIN_ONLY_ROLES = {"security_admin"}

# Roles that can trigger scans
SCAN_EXECUTE_ROLES = {"security_analyst", "security_admin"}

WRITE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


def require_role(min_role: str = "viewer"):
    """Dependency that enforces role-based access control.

    Args:
        min_role: Minimum role required. Use 'viewer' for read,
                  'security_analyst' for write ops, 'security_admin' for admin ops.
    """
    async def _require_role(request: Request, current_user: User = Depends(get_current_user)):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if token and is_blacklisted(token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked")
        required = ROLE_HIERARCHY.get(min_role, 0)
        user_level = ROLE_HIERARCHY.get(current_user.role, 0)
        if user_level < required:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        # Write operations require at least security_analyst
        if request.method in WRITE_METHODS and current_user.role not in WRITE_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' cannot perform write operations",
            )
        return current_user

    return _require_role


def require_admin():
    """Shortcut for require_role('security_admin') — used for user/system management."""
    return require_role("security_admin")


def require_analyst():
    """Shortcut for require_role('security_analyst') — used for scan/vuln write operations."""
    return require_role("security_analyst")


def get_current_user_optional(request: Request, db: SessionLocal = Depends(get_db)):
    """Optional auth dependency — returns User if token is valid, None otherwise."""
    from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
    import jwt as pyjwt

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header[7:]
    if not token or is_blacklisted(token):
        return None
    try:
        payload = pyjwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        user_id = payload.get("sub")
        if not user_id:
            return None
        user = db.query(User).filter(User.id == user_id).first()
        return user
    except (JWTError, Exception):
        return None


def can_execute_scans():
    """Dependency for scan execution endpoints."""
    async def _check(request: Request, current_user: User = Depends(get_current_user)):
        if current_user.role not in SCAN_EXECUTE_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only security analysts and admins can execute scans",
            )
        return current_user
    return _check
