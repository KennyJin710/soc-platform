"""User management service — CRUD, API tokens."""

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from core.security import hash_password, create_api_token_hash

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))

# ---------------------------------------------------------------------------
# CRUD helpers
# ---------------------------------------------------------------------------


def get_user_by_id(db: Session, user_id: int):
    from models.user import User
    return db.query(User).filter(User.id == user_id).first()


def get_user_by_username(db: Session, username: str):
    from models.user import User
    return db.query(User).filter(User.username == username).first()


def list_users(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    search: Optional[str] = None,
):
    """List users with pagination and filtering."""
    from models.user import User
    from sqlalchemy import or_

    query = db.query(User)

    if role:
        query = query.filter(User.role == role)
    if is_active is not None:
        query = query.filter(User.is_active == is_active)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(User.username.ilike(pattern), User.display_name.ilike(pattern), User.email.ilike(pattern))
        )

    total = query.count()
    offset = (page - 1) * page_size
    users = query.order_by(User.id.desc()).offset(offset).limit(page_size).all()
    return users, total


def update_user(db: Session, user_id: int, update_data: dict):
    """Update user fields."""
    from models.user import User
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return None
    for key, value in update_data.items():
        if value is not None and hasattr(user, key):
            setattr(user, key, value)
    db.commit()
    db.refresh(user)
    return user


def set_user_status(db: Session, user_id: int, is_active: bool):
    """Enable or disable a user."""
    from models.user import User
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return None
    user.is_active = is_active
    db.commit()
    db.refresh(user)
    return user


def delete_user(db: Session, user_id: int) -> bool:
    """Delete a user (hard delete)."""
    from models.user import User
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return False
    db.delete(user)
    db.commit()
    return True


# ---------------------------------------------------------------------------
# API Token management
# ---------------------------------------------------------------------------


def create_api_token(db: Session, user_id: int, name: str, rate_limit: int = 60, expires_days: Optional[int] = None):
    """Generate a new API token for a user. Returns (plain_token, ApiToken record)."""
    from models.user import ApiToken

    plain_token = f"soc_{secrets.token_urlsafe(32)}"
    token_hash = create_api_token_hash(plain_token)

    expires_at = None
    if expires_days:
        expires_at = datetime.now(_BJT) + timedelta(days=expires_days)

    record = ApiToken(
        user_id=user_id,
        name=name,
        token_hash=token_hash,
        rate_limit=rate_limit,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return plain_token, record


def revoke_api_token(db: Session, token_id: int, user_id: int) -> bool:
    """Revoke an API token (set is_active=False)."""
    from models.user import ApiToken
    token = db.query(ApiToken).filter(ApiToken.id == token_id, ApiToken.user_id == user_id).first()
    if not token:
        return False
    token.is_active = False
    db.commit()
    return True


def list_api_tokens(db: Session, user_id: int):
    """List active API tokens for a user."""
    from models.user import ApiToken
    return db.query(ApiToken).filter(ApiToken.user_id == user_id, ApiToken.is_active == True).all()
