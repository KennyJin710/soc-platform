"""认证路由 — 登录、刷新、登出、用户信息、修改密码"""

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))

from core.database import get_db
from core.auth import (
    hash_password, verify_password, create_access_token, create_refresh_token,
    decode_token, get_current_user,
)
from services.token_blacklist import blacklist_token
from core.audit import add_audit_log
from core.rate_limit import login_rate_limit
from core.password_policy import validate_password
from models.models import User

router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class PasswordChange(BaseModel):
    old_password: str
    new_password: str


@router.post("/login")
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    login_rate_limit(request)
    user = db.query(User).filter(User.username == req.username).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    now = datetime.now(_BJT)
    locked = user.locked_until
    if locked:
        locked_utc = locked.replace(tzinfo=timezone.utc) if locked.tzinfo is None else locked
        if locked_utc > now:
            remaining = (locked_utc - now).seconds
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked, try again in {remaining // 60 + 1} minutes",
            )
    if not verify_password(req.password, user.password_hash):
        user.failed_login += 1
        if user.failed_login >= 5:
            # 指数递增锁定：5次5min, 10次15min, 15次30min, 上限60min
            lock_min = min(60, 5 * (user.failed_login // 5))
            user.locked_until = datetime.now(_BJT) + __import__("datetime").timedelta(minutes=lock_min)
        db.commit()
        # 指数退避：第3次起响应延迟递增（1s, 2s, 4s...上限5s）
        if user.failed_login >= 3:
            import time
            delay = min(5.0, 0.5 * (2 ** (user.failed_login - 3)))
            time.sleep(delay)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    user.failed_login = 0
    user.locked_until = None
    db.commit()
    access = create_access_token(user.id, user.role)
    refresh = create_refresh_token(user.id)
    add_audit_log(db, user.username, "login", "user", user.id, ip_address=request.client.host)
    return {"access_token": access, "refresh_token": refresh, "token_type": "bearer"}


@router.post("/refresh")
def refresh(req: RefreshRequest, db: Session = Depends(get_db)):
    payload = decode_token(req.refresh_token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    # Check if refresh token was issued before password change (session revocation)
    token_iat = payload.get("iat")
    if token_iat:
        from services.token_blacklist import is_user_token_revoked
        if isinstance(token_iat, datetime):
            token_iat = token_iat.timestamp()
        if is_user_token_revoked(user.id, token_iat):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked due to password change")
    access = create_access_token(user.id, user.role)
    return {"access_token": access, "token_type": "bearer"}


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if token:
        blacklist_token(token)
    add_audit_log(db, current_user.username, "logout", "user", current_user.id)
    return {"message": "Logged out"}


@router.get("/me")
def me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "role": current_user.role,
        "display_name": current_user.display_name,
        "email": current_user.email,
        "is_active": current_user.is_active,
    }


@router.put("/password")
def change_password(
    req: PasswordChange,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from core.rate_limit import password_rate_limit
    password_rate_limit(current_user.id)(request)
    if not verify_password(req.old_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Old password incorrect")
    validate_password(req.new_password, username=current_user.username, old_password=req.old_password)
    current_user.password_hash = hash_password(req.new_password)
    db.commit()
    # Revoke all existing sessions for this user (except current token)
    from services.token_blacklist import blacklist_all_user_tokens
    blacklist_all_user_tokens(current_user.id)
    add_audit_log(db, current_user.username, "change_password", "user", current_user.id,
                  detail={"message": "All other sessions revoked"}, ip_address=request.client.host)
    return {"message": "Password changed, all other sessions have been revoked"}
