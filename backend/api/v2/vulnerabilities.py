"""Vulnerability management routes — CRUD, status, stats, asset links."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from models.user import User
from schemas.common import PaginatedResponse, PaginationParams
from schemas.vulnerability import (
    VulnerabilityCreate,
    VulnerabilityUpdate,
    VulnerabilityResponse,
    VulnerabilityStatusUpdate,
    VulnHistoryResponse,
    VulnStatsResponse,
    TopRiskAsset,
    AssociateAssetRequest,
    BatchDeleteRequest,
)
import services.vulnerability as vuln_svc

logger = logging.getLogger(__name__)

router = APIRouter()

VALID_STATUSES = {"discovered", "confirmed", "fixing", "pending_verify", "verified", "closed", "false_positive", "risk_accepted"}
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _validate_enums(severity: Optional[str], status_filter: Optional[str]):
    if severity and severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")
    if status_filter and status_filter not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status: {status_filter}")


# ---------------------------------------------------------------------------
# List & Create
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[VulnerabilityResponse])
def list_vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    asset_id: Optional[int] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """List vulnerabilities with pagination and filters."""
    _validate_enums(severity, status)

    items, total = vuln_svc.list_vulnerabilities(
        db, page=page, page_size=page_size,
        severity=severity, status=status,
        asset_id=asset_id, search=search,
    )
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[VulnerabilityResponse(**vuln_svc._to_response(v)) for v in items],
        total=total,
        params=params,
    )


@router.post("", response_model=VulnerabilityResponse, status_code=status.HTTP_201_CREATED)
def create_vulnerability(
    body: VulnerabilityCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Create a new vulnerability."""
    data = body.model_dump(exclude_unset=True)
    if data.get("compliance_tags") is not None:
        data["compliance_tags"] = data["compliance_tags"]  # list → JSON
    vuln = vuln_svc.create_vulnerability(db, data, user.id)
    return VulnerabilityResponse(**vuln_svc._to_response(vuln))


# ---------------------------------------------------------------------------
# Stats & Top Risks
# ---------------------------------------------------------------------------

@router.get("/stats", response_model=VulnStatsResponse)
def get_vuln_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Vulnerability statistics by severity and status."""
    stats = vuln_svc.get_vuln_stats(db)
    return VulnStatsResponse(**stats)


@router.get("/top-risks", response_model=list[TopRiskAsset])
def get_top_risks(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Top N risk assets by vulnerability score."""
    return [TopRiskAsset(**a) for a in vuln_svc.get_top_risk_assets(db, limit)]


# ---------------------------------------------------------------------------
# Detail & Update & Delete
# ---------------------------------------------------------------------------

@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
def get_vulnerability(
    vuln_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Get vulnerability details."""
    vuln = vuln_svc.get_vulnerability(db, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return VulnerabilityResponse(**vuln_svc._to_response(vuln))


@router.put("/{vuln_id}", response_model=VulnerabilityResponse)
def update_vulnerability(
    vuln_id: int,
    body: VulnerabilityUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Update vulnerability fields."""
    data = body.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(status_code=400, detail="No fields to update")
    try:
        vuln = vuln_svc.update_vulnerability(db, vuln_id, data, user.id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return VulnerabilityResponse(**vuln_svc._to_response(vuln))


@router.patch("/{vuln_id}/status", response_model=VulnerabilityResponse)
def update_vulnerability_status(
    vuln_id: int,
    body: VulnerabilityStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Update vulnerability status with comment."""
    try:
        vuln = vuln_svc.update_vulnerability_status(
            db, vuln_id, body.status, user.id, body.comment,
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return VulnerabilityResponse(**vuln_svc._to_response(vuln))


@router.delete("/{vuln_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vulnerability(
    vuln_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Delete a vulnerability."""
    try:
        vuln_svc.delete_vulnerability(db, vuln_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/batch-delete")
def batch_delete_vulnerabilities(
    body: BatchDeleteRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Delete multiple vulnerabilities."""
    count = vuln_svc.batch_delete(db, body.ids)
    return {"deleted": count}


# ---------------------------------------------------------------------------
# Asset association
# ---------------------------------------------------------------------------

@router.post("/{vuln_id}/assets", status_code=status.HTTP_201_CREATED)
def associate_asset(
    vuln_id: int,
    body: AssociateAssetRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Link an asset to a vulnerability."""
    try:
        link = vuln_svc.associate_asset(db, vuln_id, body.asset_id, body.evidence, user.id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"id": link.id, "vulnerability_id": vuln_id, "asset_id": body.asset_id}


@router.delete("/{vuln_id}/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def disassociate_asset(
    vuln_id: int,
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Remove asset link from a vulnerability."""
    try:
        vuln_svc.disassociate_asset(db, vuln_id, asset_id, user.id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

@router.get("/{vuln_id}/history", response_model=PaginatedResponse[VulnHistoryResponse])
def get_vuln_history(
    vuln_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Get vulnerability change history."""
    items, total = vuln_svc.get_vuln_history(db, vuln_id, page, page_size)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[VulnHistoryResponse.model_validate(h) for h in items],
        total=total,
        params=params,
    )
