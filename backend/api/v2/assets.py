"""Asset management routes — CRUD, tags, stats, batch operations, import."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_role, require_write, require_delete
from models.user import User
from schemas.common import PaginatedResponse, PaginationParams
from schemas.asset import (
    AssetCreate,
    AssetUpdate,
    AssetResponse,
    AssetStatsResponse,
    AssetBatchCreateRequest,
    AssetBatchDeleteRequest,
    AssetTagRequest,
)
from services.asset import (
    create_asset,
    get_asset_by_id,
    get_asset_tags,
    add_asset_tags,
    remove_asset_tag,
    list_assets,
    update_asset,
    delete_asset,
    batch_create_assets,
    batch_delete_assets,
    get_asset_stats,
    count_vulnerabilities_for_asset,
)

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Asset CRUD
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[AssetResponse])
def list_assets_endpoint(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    asset_type: Optional[str] = None,
    business_unit: Optional[str] = None,
    environment: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """List assets with pagination and filtering."""
    assets, total = list_assets(db, page, page_size, status, asset_type, business_unit, environment, search)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[_enrich_asset(a, db) for a in assets],
        total=total,
        params=params,
    )


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset_endpoint(
    body: AssetCreate,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Create an asset."""
    asset = create_asset(db, body.model_dump(), created_by=_current_user.id)
    return _enrich_asset(asset, db)


@router.get("/stats", response_model=AssetStatsResponse)
def asset_stats(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Get aggregate asset statistics."""
    return AssetStatsResponse(**get_asset_stats(db))


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset_endpoint(
    asset_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Get asset details with tags and vulnerability count."""
    asset = get_asset_by_id(db, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return _enrich_asset(asset, db)


@router.put("/{asset_id}", response_model=AssetResponse)
def update_asset_endpoint(
    asset_id: int,
    body: AssetUpdate,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Update an asset."""
    asset = update_asset(db, asset_id, body.model_dump(exclude_unset=True))
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return _enrich_asset(asset, db)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset_endpoint(
    asset_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("admin")),
):
    """Delete an asset."""
    if not delete_asset(db, asset_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")


# ---------------------------------------------------------------------------
# Batch operations
# ---------------------------------------------------------------------------

@router.post("/batch", response_model=list[AssetResponse], status_code=status.HTTP_201_CREATED)
def batch_create_endpoint(
    body: AssetBatchCreateRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Batch create assets (max 500)."""
    items = [item.model_dump() for item in body.items]
    created = batch_create_assets(db, items, created_by=_current_user.id)
    return [AssetResponse.model_validate(a) for a in created]


@router.post("/batch-delete", status_code=status.HTTP_204_NO_CONTENT)
def batch_delete_endpoint(
    body: AssetBatchDeleteRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("admin")),
):
    """Batch delete assets."""
    deleted = batch_delete_assets(db, body.ids)
    if deleted == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No matching assets found")


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

@router.get("/{asset_id}/tags", response_model=list[str])
def get_tags(asset_id: int, db: Session = Depends(get_db), _current_user: User = Depends(get_current_user)):
    """Get asset tags."""
    asset = get_asset_by_id(db, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return get_asset_tags(db, asset_id)


@router.post("/{asset_id}/tags", response_model=list[str])
def add_tags(
    asset_id: int,
    body: AssetTagRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Add tags to an asset."""
    asset = get_asset_by_id(db, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return add_asset_tags(db, asset_id, body.tags)


@router.delete("/{asset_id}/tags/{tag}", status_code=status.HTTP_204_NO_CONTENT)
def remove_tag(
    asset_id: int,
    tag: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Remove a tag from an asset."""
    if not remove_asset_tag(db, asset_id, tag):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tag not found")


# ---------------------------------------------------------------------------
# Excel import
# ---------------------------------------------------------------------------

@router.post("/import")
async def import_assets(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Import assets from an Excel file (.xlsx)."""
    if not file.filename.endswith((".xlsx", ".xls")):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .xlsx files are supported")

    import io
    from openpyxl import load_workbook

    content = await file.read()
    wb = load_workbook(io.BytesIO(content), read_only=True)
    ws = wb.active
    headers = [cell.value.strip() if cell.value else "" for cell in next(ws.iter_rows(min_row=1, max_row=1))]
    ip_col = headers.index("ip") if "ip" in headers else 0

    items = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row or not row[ip_col]:
            continue
        item = {"ip": str(row[ip_col]).strip()}
        for i, h in enumerate(headers):
            if h and i != ip_col and row[i] is not None:
                item[h] = str(row[i]).strip()
        items.append(item)
    wb.close()

    if not items:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No valid rows found")

    created = batch_create_assets(db, items, created_by=_current_user.id)
    return {"imported": len(created), "total": len(items)}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _enrich_asset(asset, db: Session) -> AssetResponse:
    """Attach tags and vuln_count to an AssetResponse."""
    resp = AssetResponse.model_validate(asset)
    resp.tags = get_asset_tags(db, asset.id)
    resp.vuln_count = count_vulnerabilities_for_asset(db, asset.id)
    return resp
