"""Report center routes — templates, generate, CRUD, status, stats."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from models.user import User
from schemas.common import PaginatedResponse, PaginationParams
from schemas.report import (
    ReportGenerateRequest,
    ReportResponse,
    ReportStatusUpdate,
    ReportTemplate,
    ReportStatsResponse,
    BatchDeleteRequest,
)
import services.report as report_svc

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

@router.get("/templates", response_model=list[ReportTemplate])
def list_templates(
    _user: User = Depends(get_current_user),
):
    """Get available report templates."""
    return [ReportTemplate(**t) for t in report_svc.get_templates()]


# ---------------------------------------------------------------------------
# Generate
# ---------------------------------------------------------------------------

@router.post("/generate", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def generate_report(
    body: ReportGenerateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Generate a new report."""
    data = body.model_dump()
    try:
        report = report_svc.generate_report(db, data, user.id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return ReportResponse.model_validate(report)


# ---------------------------------------------------------------------------
# Stats (before /{id} to avoid path conflicts)
# ---------------------------------------------------------------------------

@router.get("/stats", response_model=ReportStatsResponse)
def report_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Get report statistics."""
    return ReportStatsResponse(**report_svc.get_report_stats(db))


# ---------------------------------------------------------------------------
# List & Filter
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[ReportResponse])
def list_reports(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    template: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """List reports with pagination and filtering."""
    items, total = report_svc.list_reports(db, page, page_size, status, template)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[ReportResponse.model_validate(r) for r in items],
        total=total,
        params=params,
    )


# ---------------------------------------------------------------------------
# Batch delete (before /{id})
# ---------------------------------------------------------------------------

@router.post("/batch-delete", status_code=status.HTTP_204_NO_CONTENT)
def batch_delete_reports(
    body: BatchDeleteRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Batch delete reports."""
    report_svc.batch_delete(db, body.ids)


# ---------------------------------------------------------------------------
# Detail
# ---------------------------------------------------------------------------

@router.get("/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Get report details."""
    report = report_svc.get_report(db, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return ReportResponse.model_validate(report)


# ---------------------------------------------------------------------------
# Status transition
# ---------------------------------------------------------------------------

@router.patch("/{report_id}/status", response_model=ReportResponse)
def update_report_status(
    report_id: int,
    body: ReportStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Update report status (approval workflow)."""
    try:
        report = report_svc.update_report_status(db, report_id, body.status, user.id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return ReportResponse.model_validate(report)


# ---------------------------------------------------------------------------
# Download (placeholder)
# ---------------------------------------------------------------------------

@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Download report file (placeholder)."""
    file_path = report_svc.download_report(db, report_id)
    if not file_path:
        raise HTTPException(status_code=404, detail="Report file not available")
    from fastapi.responses import FileResponse
    import os
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Report file not found on disk")
    return FileResponse(file_path, filename=os.path.basename(file_path))


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------

@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Delete a report."""
    if not report_svc.delete_report(db, report_id):
        raise HTTPException(status_code=404, detail="Report not found")
