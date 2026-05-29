"""User management routes — CRUD, status toggle, API token management."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_role
from models.user import User
from schemas.common import PaginationParams, PaginatedResponse, ApiResponse
from schemas.user import (
    UserCreate,
    UserUpdate,
    UserResponse,
    ApiTokenCreate,
    ApiTokenResponse,
    ApiTokenCreatedResponse,
)
from services.user import (
    list_users,
    get_user_by_id,
    update_user as svc_update_user,
    set_user_status,
    delete_user as svc_delete_user,
    create_api_token,
    revoke_api_token,
    list_api_tokens,
)
from services.auth import create_user as svc_create_user

logger = __import__("logging").getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# User CRUD (super_admin only)
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[UserResponse])
def list_users_endpoint(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("super_admin")),
):
    """List all users (super_admin only)."""
    users, total = list_users(db, page, page_size, role, is_active, search)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[UserResponse.model_validate(u) for u in users],
        total=total,
        params=params,
    )


@router.get("/{user_id}", response_model=UserResponse)
def get_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get user details. Users can view their own profile; super_admin can view all."""
    if current_user.id != user_id and current_user.role != "super_admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot view other users")
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return UserResponse.model_validate(user)


@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("super_admin")),
):
    """Create a new user (super_admin only)."""
    user = svc_create_user(db, body.model_dump())
    return UserResponse.model_validate(user)


@router.put("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    body: UserUpdate,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("super_admin")),
):
    """Update user (super_admin only)."""
    user = svc_update_user(db, user_id, body.model_dump(exclude_unset=True))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return UserResponse.model_validate(user)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("super_admin")),
):
    """Delete user (super_admin only)."""
    if not svc_delete_user(db, user_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")


@router.patch("/{user_id}/status", response_model=UserResponse)
def toggle_user_status(
    user_id: int,
    is_active: bool = Query(..., description="Enable (true) or disable (false) user"),
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("super_admin")),
):
    """Enable/disable a user account."""
    user = set_user_status(db, user_id, is_active)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return UserResponse.model_validate(user)


# ---------------------------------------------------------------------------
# API Token management (users manage their own tokens)
# ---------------------------------------------------------------------------

@router.post("/api-tokens", response_model=ApiTokenCreatedResponse)
def create_token(
    body: ApiTokenCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Generate a new API token."""
    plain_token, record = create_api_token(
        db, current_user.id, body.name, body.rate_limit, body.expires_days
    )
    resp = ApiTokenCreatedResponse.model_validate(record)
    resp.token = plain_token
    return resp


@router.delete("/api-tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_token(
    token_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke an API token."""
    if not revoke_api_token(db, token_id, current_user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")


@router.get("/api-tokens", response_model=list[ApiTokenResponse])
def list_tokens(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List own API tokens."""
    return [ApiTokenResponse.model_validate(t) for t in list_api_tokens(db, current_user.id)]
