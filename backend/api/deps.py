"""Dependency injection — get_db, get_current_user, require_role (v2)."""

import logging
from typing import Generator, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt as _jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError as JWTError
from sqlalchemy.orm import Session

from core.config import SECRET_KEY
from core.database import SessionLocal

logger = logging.getLogger(__name__)

security_scheme = HTTPBearer(auto_error=False)

# RBAC hierarchy — higher number = more privileges
ROLE_LEVELS = {
    "super_admin": 5,
    "admin": 4,
    "security_engineer": 3,
    "viewer": 2,
    "auditor": 1,
}


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: Session = Depends(get_db),
):
    """Parse JWT, check blacklist, return User model instance."""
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

    # Check token blacklist (JTI)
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
    """Dependency factory: enforce minimum RBAC role.

    Usage:
        @router.post("/", dependencies=[Depends(require_role("admin"))])
        or
        def my_endpoint(user=Depends(require_role("security_engineer"))):
    """
    def _check(current_user=Depends(get_current_user)):
        user_level = ROLE_LEVELS.get(current_user.role, 0)
        required_level = ROLE_LEVELS.get(min_role, 0)
        if user_level < required_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is below required '{min_role}'",
            )
        return current_user

    return _check


def require_write(current_user=Depends(get_current_user)):
    """Shortcut: require at least security_engineer for write ops."""
    user_level = ROLE_LEVELS.get(current_user.role, 0)
    if user_level < ROLE_LEVELS["security_engineer"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Write access requires security_engineer role")
    return current_user


def require_delete(current_user=Depends(get_current_user)):
    """Shortcut: require at least admin for delete ops."""
    user_level = ROLE_LEVELS.get(current_user.role, 0)
    if user_level < ROLE_LEVELS["admin"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Delete access requires admin role")
    return current_user
