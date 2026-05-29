"""POC management API — v2 routes."""

import json
import logging

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from schemas.poc import (
    PocResponse,
    PocStatusUpdate,
    BatchDeleteRequest,
)
from services import poc as poc_svc

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("", response_model=dict)
def list_pocs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    poc_type: str = Query(None, description="Filter by POC type"),
    severity: str = Query(None, description="Filter by severity"),
    status: str = Query(None, description="Filter by status"),
    search: str = Query(None, description="Search keyword"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """List POCs with filters."""
    result = poc_svc.list_pocs(db, page, page_size, poc_type, severity, status, search)
    items = [PocResponse.model_validate(p) for p in result["items"]]
    return {
        "total": result["total"],
        "page": result["page"],
        "page_size": result["page_size"],
        "items": [i.model_dump() for i in items],
    }


@router.post("", status_code=status.HTTP_201_CREATED, response_model=PocResponse)
async def upload_poc(
    file: UploadFile = File(..., description="POC file (.yaml or .py)"),
    metadata: str = Form(..., description="JSON metadata: name, description, poc_type, severity, etc."),
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Upload a POC file with metadata (multipart/form-data)."""
    try:
        meta = json.loads(metadata)
    except json.JSONDecodeError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="metadata must be valid JSON")

    try:
        poc = poc_svc.upload_poc(db, file, meta, user.id)
        db.commit()
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    return PocResponse.model_validate(poc)


@router.get("/{poc_id}", response_model=PocResponse)
def get_poc(
    poc_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get POC detail."""
    poc = poc_svc.get_poc(db, poc_id)
    if not poc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="POC not found")
    return PocResponse.model_validate(poc)


@router.put("/{poc_id}", response_model=PocResponse)
def update_poc(
    poc_id: int,
    # Accept JSON body with fields to update
    db: Session = Depends(get_db),
    user=Depends(require_write),
    name: str = None,
    description: str = None,
    target_component: str = None,
    cve_id: str = None,
    severity: str = None,
    tags: str = None,  # JSON string
):
    """Update POC metadata. Accepts form fields or query params."""
    from schemas.poc import PocUpdate
    data = {}
    if name is not None:
        data["name"] = name
    if description is not None:
        data["description"] = description
    if target_component is not None:
        data["target_component"] = target_component
    if cve_id is not None:
        data["cve_id"] = cve_id
    if severity is not None:
        data["severity"] = severity
    if tags is not None:
        import json as _json
        try:
            data["tags"] = _json.loads(tags)
        except Exception:
            data["tags"] = tags.split(",")
    poc = poc_svc.update_poc(db, poc_id, data, user.id)
    if not poc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="POC not found")
    db.commit()
    return PocResponse.model_validate(poc)


@router.patch("/{poc_id}/status", response_model=PocResponse)
def update_poc_status(
    poc_id: int,
    data: PocStatusUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Update POC verification status."""
    poc = poc_svc.update_poc_status(db, poc_id, data.status, user.id, data.comment)
    if not poc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="POC not found")
    db.commit()
    return PocResponse.model_validate(poc)


@router.delete("/{poc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_poc(
    poc_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_delete),
):
    """Delete POC and its files."""
    if not poc_svc.delete_poc(db, poc_id, user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="POC not found")
    db.commit()


@router.post("/batch-delete")
def batch_delete(
    req: BatchDeleteRequest,
    db: Session = Depends(get_db),
    user=Depends(require_delete),
):
    """Batch delete POCs."""
    count = poc_svc.batch_delete(db, req.ids, user.id)
    db.commit()
    return {"deleted": count}
