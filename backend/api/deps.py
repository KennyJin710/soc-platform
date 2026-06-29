"""Dependency injection — get_db, get_current_user, require_role (v2).

RBAC single source of truth: core.rbac.ROLE_HIERARCHY
Legacy v2 role names (security_engineer, admin) are auto-resolved to canonical v1 names.
"""

import logging
from typing import Generator, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt as _jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError as JWTError
from sqlalchemy.orm import Session

from core.config import SECRET_KEY
from core.database import SessionLocal
from core.rbac import ROLE_HIERARCHY

logger = logging.getLogger(__name__)

security_scheme = HTTPBearer(auto_error=False)

# Legacy v2 role name -> canonical v1 name mapping
_ROLE_ALIASES = {
    "security_engineer": "security_analyst",
    "admin": "security_admin",
}


def _resolve_role(role_name: str) -> str:
    return _ROLE_ALIASES.get(role_name, role_name)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: Session = Depends(get_db),
):
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    token = credentials.credentials
    try:
        payload = _jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    token_type = payload.get("type")
    if token_type != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")

    jti = payload.get("jti")
    if jti:
        from models.user import TokenBlacklist
        if db.query(TokenBlacklist).filter(TokenBlacklist.token_jti == jti).first():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")

    from models.user import User
    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def require_role(min_role: str):
    """Dependency factory: enforce minimum RBAC role (v2 compat).

    Supports legacy v2 role names (security_engineer, admin) via alias mapping.
    """
    resolved = _resolve_role(min_role)
    def _check(current_user=Depends(get_current_user)):
        user_level = ROLE_HIERARCHY.get(current_user.role, 0)
        required_level = ROLE_HIERARCHY.get(resolved, 0)
        if user_level < required_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is below required '{resolved}'",
            )
        return current_user

    return _check


def require_write(current_user=Depends(get_current_user)):
    """Shortcut: require at least security_analyst for write ops."""
    user_level = ROLE_HIERARCHY.get(current_user.role, 0)
    if user_level < ROLE_HIERARCHY.get("security_analyst", 0):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Write access requires security_analyst role")
    return current_user


def require_delete(current_user=Depends(get_current_user)):
    """Shortcut: require at least security_admin for delete ops."""
    user_level = ROLE_HIERARCHY.get(current_user.role, 0)
    if user_level < ROLE_HIERARCHY.get("security_admin", 0):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Delete access requires security_admin role")
    return current_user
