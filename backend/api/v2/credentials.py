"""Credential vault API — v2 routes."""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from schemas.credential import (
    CredentialCreate,
    CredentialUpdate,
    CredentialResponse,
    CredentialPlaintextResponse,
    CredentialGroupResponse,
    BatchDeleteRequest,
)
from services import credential as cred_svc

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("", response_model=dict)
def list_credentials(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    type: str = Query(None, description="Filter by credential type"),
    group: str = Query(None, description="Filter by credential group"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """List credentials (metadata only, no plaintext)."""
    result = cred_svc.list_credentials(db, user.id, page, page_size, type, group)
    items = [CredentialResponse.model_validate(c) for c in result["items"]]
    return {
        "total": result["total"],
        "page": result["page"],
        "page_size": result["page_size"],
        "items": [i.model_dump() for i in items],
    }


@router.post("", status_code=status.HTTP_201_CREATED, response_model=CredentialResponse)
def create_credential(
    data: CredentialCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Create a new credential (value encrypted with AES-256-GCM)."""
    cred = cred_svc.create_credential(db, data.model_dump(), user.id)
    db.commit()
    return CredentialResponse.model_validate(cred)


@router.get("/groups", response_model=list[CredentialGroupResponse])
def get_groups(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get credential groups with counts."""
    return cred_svc.get_credential_groups(db, user.id)


@router.get("/{cred_id}", response_model=CredentialResponse)
def get_credential(
    cred_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get credential metadata (no plaintext)."""
    cred = cred_svc.get_credential(db, cred_id, user.id)
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    return CredentialResponse.model_validate(cred)


@router.get("/{cred_id}/plaintext", response_model=CredentialPlaintextResponse)
def get_credential_plaintext(
    cred_id: int,
    task_id: int = Query(None),
    purpose: str = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Decrypt and return credential plaintext. Writes usage log."""
    result = cred_svc.get_credential_plaintext(db, cred_id, user.id, task_id, purpose)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found or decryption failed")
    db.commit()
    return CredentialPlaintextResponse(**result)


@router.put("/{cred_id}", response_model=CredentialResponse)
def update_credential(
    cred_id: int,
    data: CredentialUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Update credential. Re-encrypts if value is changed."""
    cred = cred_svc.update_credential(db, cred_id, data.model_dump(exclude_unset=True), user.id)
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    db.commit()
    return CredentialResponse.model_validate(cred)


@router.delete("/{cred_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_credential(
    cred_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_delete),
):
    """Delete a credential."""
    if not cred_svc.delete_credential(db, cred_id, user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    db.commit()


@router.post("/batch-delete")
def batch_delete(
    req: BatchDeleteRequest,
    db: Session = Depends(get_db),
    user=Depends(require_delete),
):
    """Batch delete credentials."""
    count = cred_svc.batch_delete(db, req.ids, user.id)
    db.commit()
    return {"deleted": count}


@router.post("/{cred_id}/test")
def test_credential(
    cred_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Test credential validity (placeholder)."""
    if cred_svc.test_credential(db, cred_id, user.id):
        return {"success": True, "message": "Credential test passed"}
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
