"""Authentication service — login, token management, password change."""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
)

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 30


def authenticate_user(db: Session, username: str, password: str) -> dict | None:
    """Authenticate a user by username and password.

    Returns dict with user info + tokens on success, None on failure.
    Handles account locking after consecutive failures.
    """
    from models.user import User

    user = db.query(User).filter(User.username == username).first()
    if not user:
        return None

    # Check if account is locked
    if user.locked_until and user.locked_until > datetime.now(_BJT):
        remaining = (user.locked_until - datetime.now(_BJT)).seconds // 60
        logger.warning("Login rejected: user %s locked for %d more minutes", username, remaining)
        return None

    # Check if user is active
    if not user.is_active:
        logger.warning("Login rejected: user %s is disabled", username)
        return None

    if not verify_password(password, user.password_hash):
        # Increment failure count
        user.login_failed_count = (user.login_failed_count or 0) + 1
        if user.login_failed_count >= MAX_LOGIN_ATTEMPTS:
            user.locked_until = datetime.now(_BJT) + timedelta(minutes=LOCKOUT_MINUTES)
            logger.warning("Account locked: user %s after %d failed attempts", username, user.login_failed_count)
        db.commit()
        return None

    # Login successful — reset counters, update last_login
    user.login_failed_count = 0
    user.locked_until = None
    user.last_login_at = datetime.now(_BJT)
    db.commit()

    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token(user.id)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "role": user.role,
            "email": user.email,
            "mfa_enabled": user.mfa_enabled,
        },
    }


def create_user(db: Session, user_data: dict) -> "User":
    """Create a new user with hashed password."""
    from models.user import User

    user = User(
        username=user_data["username"],
        email=user_data.get("email"),
        password_hash=hash_password(user_data["password"]),
        display_name=user_data.get("display_name"),
        role=user_data.get("role", "security_engineer"),
        department=user_data.get("department"),
        phone=user_data.get("phone"),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def revoke_token(db: Session, token_jti: str, expires_at: datetime) -> None:
    """Add a token JTI to the blacklist table."""
    from models.user import TokenBlacklist

    entry = TokenBlacklist(token_jti=token_jti, expires_at=expires_at)
    db.add(entry)
    db.commit()


def is_token_revoked(db: Session, token_jti: str) -> bool:
    """Check if a token JTI is in the blacklist."""
    from models.user import TokenBlacklist

    entry = db.query(TokenBlacklist).filter(TokenBlacklist.token_jti == token_jti).first()
    return entry is not None
