"""Report service — templates, generation, status transitions, stats."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from models.report import Report

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

REPORT_TEMPLATES = {
    "security_assessment": {
        "id": "security_assessment",
        "name": "安全评估报告",
        "description": "综合安全评估报告，包含漏洞详情和修复建议",
        "icon": "shield",
    },
    "vulnerability_report": {
        "id": "vulnerability_report",
        "name": "漏洞详情报告",
        "description": "聚焦漏洞发现，按严重级别分组展示详细信息",
        "icon": "bug",
    },
    "scan_summary": {
        "id": "scan_summary",
        "name": "扫描摘要报告",
        "description": "管理层摘要，包含关键指标和风险趋势",
        "icon": "chart",
    },
    "store_assessment": {
        "id": "store_assessment",
        "name": "门店安全评估报告",
        "description": "面向门店场景的安全评估报告",
        "icon": "shop",
    },
}

VALID_STATUSES = {"draft", "pending_review", "approved", "published", "archived"}

# Allowed status transitions: key → set of valid next states
_STATUS_TRANSITIONS = {
    "draft": {"pending_review", "archived"},
    "pending_review": {"approved", "draft", "archived"},
    "approved": {"published", "draft", "archived"},
    "published": {"archived"},
    "archived": set(),
}


def get_templates() -> list[dict]:
    """Return all report templates."""
    return list(REPORT_TEMPLATES.values())


# ---------------------------------------------------------------------------
# Generate
# ---------------------------------------------------------------------------

def generate_report(db: Session, data: dict, user_id: int) -> Report:
    """Generate a report. Creates a Report record with status='draft'."""
    template_key = data.get("template", "security_assessment")
    template = REPORT_TEMPLATES.get(template_key)
    if not template:
        raise ValueError(f"Unknown template: {template_key}")

    fmt = data.get("format", "pdf")
    report = Report(
        title=data.get("title", template["name"]),
        report_type="scan",  # default type
        status="draft",
        format=fmt,
        template_name=template_key,
        created_by=user_id,
        scope={
            "scan_task_id": data.get("scan_task_id"),
            "date_range": data.get("date_range"),
        },
    )

    db.add(report)
    db.flush()

    # If PDF format, attempt PDF generation (placeholder)
    if fmt == "pdf":
        file_path = _generate_pdf(report, data)
        if file_path:
            report.file_path = file_path

    db.commit()
    db.refresh(report)
    return report


def _generate_pdf(report: Report, data: dict) -> Optional[str]:
    """Placeholder: generate PDF file, return file path."""
    # TODO: integrate with actual PDF generation (weasyprint / reportlab)
    logger.info("PDF generation placeholder for report %d", report.id)
    return None


# ---------------------------------------------------------------------------
# List / Get
# ---------------------------------------------------------------------------

def list_reports(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    status: Optional[str] = None,
    template: Optional[str] = None,
) -> tuple[list[Report], int]:
    """Return (items, total) for paginated report list."""
    query = db.query(Report)

    if status:
        query = query.filter(Report.status == status)
    if template:
        query = query.filter(Report.template_name == template)

    total = query.count()
    offset = (page - 1) * page_size
    items = query.order_by(Report.created_at.desc()).offset(offset).limit(page_size).all()
    return items, total


def get_report(db: Session, report_id: int) -> Optional[Report]:
    """Get report by ID."""
    return db.query(Report).filter(Report.id == report_id).first()


# ---------------------------------------------------------------------------
# Status transitions
# ---------------------------------------------------------------------------

def update_report_status(db: Session, report_id: int, status: str, user_id: int) -> Report:
    """Transition report status with validation."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise ValueError(f"Report {report_id} not found")

    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {status}")

    allowed = _STATUS_TRANSITIONS.get(report.status, set())
    if status not in allowed:
        raise ValueError(
            f"Cannot transition from '{report.status}' to '{status}'. "
            f"Allowed: {allowed or 'none'}"
        )

    report.status = status

    # Track reviewer / publisher
    if status in ("approved", "pending_review"):
        report.reviewed_by = user_id
        report.reviewed_at = _now()
    if status == "published":
        report.published_at = _now()

    db.commit()
    db.refresh(report)
    return report


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------

def delete_report(db: Session, report_id: int) -> bool:
    """Delete a single report. Returns True if deleted."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        return False
    db.delete(report)
    db.commit()
    return True


def batch_delete(db: Session, ids: list[int]) -> int:
    """Delete multiple reports. Returns count deleted."""
    count = db.query(Report).filter(Report.id.in_(ids)).delete(synchronize_session="fetch")
    db.commit()
    return count


# ---------------------------------------------------------------------------
# Download (placeholder)
# ---------------------------------------------------------------------------

def download_report(db: Session, report_id: int) -> Optional[str]:
    """Return file path for download. Placeholder."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        return None
    return report.file_path


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def get_report_stats(db: Session) -> dict:
    """Aggregate report statistics by status."""
    rows = (
        db.query(Report.status, func.count(Report.id))
        .group_by(Report.status)
        .all()
    )
    stats = {"total": 0}
    for s in VALID_STATUSES:
        stats[s] = 0
    for status_val, cnt in rows:
        if status_val in stats:
            stats[status_val] = cnt
        stats["total"] += cnt
    return stats
