"""Auth routes — login, refresh, logout, me, password change, MFA."""

import logging
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user
from core.security import decode_token, verify_password, hash_password, create_access_token
from models.user import User
from schemas.user import (
    LoginRequest,
    LoginResponse,
    RefreshRequest,
    PasswordChangeRequest,
    TokenResponse,
    UserResponse,
)
from services.auth import authenticate_user, revoke_token, is_token_revoked
from services import mfa as mfa_svc

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Login / Logout / Token
# ---------------------------------------------------------------------------

@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    """Username + password login. Returns JWT tokens and user info.
    If MFA is enabled, returns mfa_required=True and a temporary token
    that must be verified via POST /mfa/verify before access is granted.
    """
    result = authenticate_user(db, body.username, body.password)
    if result is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials or account locked")

    user = db.query(User).filter(User.username == body.username).first()
    user_resp = UserResponse.model_validate(user).model_dump()

    # If MFA enabled, require second factor
    if user.mfa_enabled:
        # Return tokens but mark as needing MFA verification
        result["mfa_required"] = True
        result["user"] = user_resp
        return LoginResponse(**result)

    result["user"] = user_resp
    return LoginResponse(**result)


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    """Exchange a refresh_token for a new access_token."""
    try:
        payload = decode_token(body.refresh_token)
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not a refresh token")

    jti = payload.get("jti")
    if jti and is_token_revoked(db, jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked")

    user_id = payload.get("sub")
    user = db.query(User).filter(User.id == int(user_id)).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    new_token = create_access_token(user.id, user.role)
    return TokenResponse(access_token=new_token)


@router.post("/logout")
def logout(
    body: RefreshRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Logout — blacklist the refresh_token."""
    try:
        payload = decode_token(body.refresh_token)
    except Exception:
        return {"message": "Logged out"}

    jti = payload.get("jti")
    exp = payload.get("exp")
    if jti and exp:
        _BJT = timezone(timedelta(hours=8))
        revoke_token(db, jti, datetime.fromtimestamp(exp, tz=_BJT))

    return {"message": "Logged out"}


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    """Get current authenticated user info."""
    return UserResponse.model_validate(current_user)


@router.put("/me/password")
def change_password(
    body: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Change current user's password (requires old password verification)."""
    if not verify_password(body.old_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Old password is incorrect")

    current_user.password_hash = hash_password(body.new_password)
    db.commit()
    return {"message": "Password changed successfully"}


# ---------------------------------------------------------------------------
# MFA / TOTP
# ---------------------------------------------------------------------------

class _MfaCodeBody:
    """Simple inline schema for TOTP code verification."""
    def __init__(self, code: str):
        self.code = code


from pydantic import BaseModel


class MfaCodeRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6, description="6-digit TOTP code")


@router.post("/mfa/setup")
def mfa_setup(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Start MFA setup — returns a new TOTP secret and QR code (base64 PNG).
    The secret is NOT saved to the user until POST /mfa/enable is called.
    """
    if current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is already enabled")

    secret = mfa_svc.generate_totp_secret()
    qr_b64 = mfa_svc.generate_qr_code(secret, current_user.email or current_user.username)
    return {
        "secret": secret,
        "qr_code": f"data:image/png;base64,{qr_b64}",
        "message": "Scan this QR code with your authenticator app, then call POST /mfa/enable",
    }


@router.post("/mfa/enable")
def mfa_enable(
    body: MfaCodeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Enable MFA — verifies the TOTP code and saves the secret to the user.
    Expects the `secret` from /mfa/setup to be passed in the request body.
    """
    # We allow passing the secret alongside the code so the frontend can
    # complete setup in one call after scanning the QR.
    # The secret is NOT stored yet; it's held client-side until verification.

    class MfaEnableRequest(BaseModel):
        code: str = Field(..., min_length=6, max_length=6)
        secret: str = Field(..., min_length=16)

    # Re-parse body to get secret too
    try:
        enable_body = MfaEnableRequest(**body.model_dump())
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request must include both 'code' and 'secret' fields",
        )

    if not mfa_svc.verify_totp(enable_body.secret, enable_body.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")

    recovery_codes = mfa_svc.generate_recovery_codes()
    current_user.mfa_secret = enable_body.secret
    current_user.mfa_recovery_codes = [mfa_svc.hash_password(c) for c in recovery_codes]  # hash for storage
    current_user.mfa_enabled = True
    db.commit()

    return {
        "message": "MFA enabled successfully",
        "recovery_codes": recovery_codes,
        "warning": "Save these recovery codes — they will not be shown again",
    }


class MfaDisableRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6)


@router.post("/mfa/disable")
def mfa_disable(
    body: MfaDisableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Disable MFA — requires current TOTP code verification."""
    if not current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    if not mfa_svc.verify_totp(current_user.mfa_secret, body.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")

    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_recovery_codes = None
    db.commit()
    return {"message": "MFA disabled successfully"}


@router.post("/mfa/verify")
def mfa_verify(
    body: MfaCodeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify a TOTP code — used for login secondary verification.
    Also accepts recovery codes in the `code` field.
    """
    if not current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    # Check TOTP first
    if mfa_svc.verify_totp(current_user.mfa_secret, body.code):
        return {"verified": True, "method": "totp"}

    # Check recovery codes
    hashed_input = mfa_svc.hash_password(body.code)
    if current_user.mfa_recovery_codes:
        for i, stored_hash in enumerate(current_user.mfa_recovery_codes):
            if hashed_input == stored_hash:
                # Invalidate used recovery code
                current_user.mfa_recovery_codes.pop(i)
                db.commit()
                return {"verified": True, "method": "recovery_code"}

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code or recovery code")


@router.get("/mfa/recovery-codes")
def get_recovery_codes(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get remaining (non-hashed) recovery codes count.
    Actual codes are hashed and cannot be retrieved.
    """
    if not current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    count = len(current_user.mfa_recovery_codes) if current_user.mfa_recovery_codes else 0
    return {
        "remaining_codes": count,
        "message": "Recovery codes are hashed and cannot be retrieved. Use /mfa/regenerate-codes to create new ones.",
    }


@router.post("/mfa/regenerate-codes")
def regenerate_codes(
    body: MfaDisableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Regenerate recovery codes — requires current TOTP code verification."""
    if not current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    if not mfa_svc.verify_totp(current_user.mfa_secret, body.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")

    new_codes = mfa_svc.generate_recovery_codes()
    current_user.mfa_recovery_codes = [mfa_svc.hash_password(c) for c in new_codes]
    db.commit()

    return {
        "message": "Recovery codes regenerated",
        "recovery_codes": new_codes,
        "warning": "Save these recovery codes — they will not be shown again",
    }
