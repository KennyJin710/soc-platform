"""Dashboard service — overview, vuln trends, risk distribution, scan stats."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func, case, and_, or_
from sqlalchemy.orm import Session

from core.cache import cached, invalidate_cache
from models.asset import Asset
from models.vulnerability import Vulnerability, VulnerabilityAsset
from models.scan import ScanTask

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------

@cached("dashboard:overview", ttl=60)
def get_overview(db: Session) -> dict:
    """Global overview: assets, vulns, score, alerts, scans."""
    # Assets
    total_assets = db.query(func.count(Asset.id)).scalar() or 0
    online_assets = db.query(func.count(Asset.id)).filter(Asset.status == "active").scalar() or 0
    offline_assets = db.query(func.count(Asset.id)).filter(Asset.status == "offline").scalar() or 0

    # Vulnerability counts by severity
    vuln_rows = (
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity)
        .all()
    )
    vuln_stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_vulns = 0
    for sev, cnt in vuln_rows:
        vuln_stats[sev] = cnt
        total_vulns += cnt

    # Security score (simple: 100 - weighted deductions)
    score = max(0, 100 - vuln_stats["critical"] * 10 - vuln_stats["high"] * 5 - vuln_stats["medium"] * 2)

    # Active alerts (high/critical open vulns as proxy)
    active_alerts = db.query(func.count(Vulnerability.id)).filter(
        Vulnerability.severity.in_(["critical", "high"]),
        Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
    ).scalar() or 0

    # Running scans
    running_scans = db.query(func.count(ScanTask.id)).filter(
        ScanTask.status.in_(["running", "queued"]),
    ).scalar() or 0

    return {
        "total_assets": total_assets,
        "online_assets": online_assets,
        "offline_assets": offline_assets,
        "total_vulnerabilities": total_vulns,
        "vulnerabilities": vuln_stats,
        "security_score": score,
        "active_alerts": active_alerts,
        "running_scans": running_scans,
    }


# ---------------------------------------------------------------------------
# Vulnerability trends
# ---------------------------------------------------------------------------

def get_vuln_trend(db: Session, days: int = 30) -> list[dict]:
    """Vulnerability creation trend by day."""
    start = _now() - timedelta(days=days)

    rows = (
        db.query(
            func.date(Vulnerability.created_at).label("day"),
            func.count(Vulnerability.id).label("count"),
        )
        .filter(Vulnerability.created_at >= start)
        .group_by(func.date(Vulnerability.created_at))
        .order_by(func.date(Vulnerability.created_at))
        .all()
    )

    return [{"date": str(r.day), "count": r.count} for r in rows]


def get_vuln_trend_by_severity(db: Session, days: int = 30) -> list[dict]:
    """Vulnerability trend broken down by severity per day."""
    start = _now() - timedelta(days=days)
    severities = ["critical", "high", "medium", "low", "info"]

    rows = (
        db.query(
            func.date(Vulnerability.created_at).label("day"),
            Vulnerability.severity,
            func.count(Vulnerability.id).label("count"),
        )
        .filter(Vulnerability.created_at >= start)
        .group_by(func.date(Vulnerability.created_at), Vulnerability.severity)
        .order_by(func.date(Vulnerability.created_at))
        .all()
    )

    # Pivot: date -> severity -> count
    daily: dict[str, dict] = {}
    for r in rows:
        d = str(r.day)
        if d not in daily:
            daily[d] = {"date": d}
        daily[d][r.severity] = r.count

    return list(daily.values())


# ---------------------------------------------------------------------------
# Risk distribution
# ---------------------------------------------------------------------------

def get_risk_distribution(db: Session) -> dict:
    """Vulnerability risk distribution by severity."""
    rows = (
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity)
        .all()
    )
    distribution = {}
    total = 0
    for sev, cnt in rows:
        distribution[sev] = cnt
        total += cnt

    # Add percentages
    for sev in distribution:
        distribution[sev] = {
            "count": distribution[sev],
            "percentage": round(distribution[sev] / total * 100, 1) if total > 0 else 0,
        }

    return distribution


# ---------------------------------------------------------------------------
# Top risk assets
# ---------------------------------------------------------------------------

def get_top_risk_assets(db: Session, limit: int = 10) -> list[dict]:
    """Top N risk assets by weighted vulnerability score."""
    severity_weight = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}

    rows = (
        db.query(
            VulnerabilityAsset.asset_id,
            func.count(VulnerabilityAsset.id).label("vuln_count"),
        )
        .join(Vulnerability, VulnerabilityAsset.vulnerability_id == Vulnerability.id)
        .filter(Vulnerability.status.in_(["discovered", "confirmed", "fixing"]))
        .group_by(VulnerabilityAsset.asset_id)
        .all()
    )

    result = []
    for asset_id, vuln_count in rows:
        vulns = (
            db.query(Vulnerability.severity)
            .join(VulnerabilityAsset, VulnerabilityAsset.vulnerability_id == Vulnerability.id)
            .filter(VulnerabilityAsset.asset_id == asset_id)
            .filter(Vulnerability.status.in_(["discovered", "confirmed", "fixing"]))
            .all()
        )
        risk_score = sum(severity_weight.get(v[0], 0) for v in vulns)

        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        result.append({
            "asset_id": asset_id,
            "ip": getattr(asset, "ip", None) if asset else None,
            "hostname": getattr(asset, "hostname", None) if asset else None,
            "vuln_count": vuln_count,
            "risk_score": risk_score,
        })

    result.sort(key=lambda x: x["risk_score"], reverse=True)
    return result[:limit]


# ---------------------------------------------------------------------------
# Recent alerts (high/critical open vulns)
# ---------------------------------------------------------------------------

def get_recent_alerts(db: Session, limit: int = 20) -> list[dict]:
    """Recent high-severity vulnerability alerts."""
    rows = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.severity.in_(["critical", "high"]),
            Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
        )
        .order_by(Vulnerability.created_at.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": v.id,
            "title": v.title,
            "severity": v.severity,
            "status": v.status,
            "cve_id": v.cve_id,
            "affected_component": v.affected_component,
            "created_at": v.created_at.isoformat() if v.created_at else None,
        }
        for v in rows
    ]


# ---------------------------------------------------------------------------
# Scan stats
# ---------------------------------------------------------------------------

def get_scan_stats(db: Session) -> dict:
    """Scan statistics: running, queued, today completed, success rate."""
    today_start = _now().replace(hour=0, minute=0, second=0, microsecond=0)

    running = db.query(func.count(ScanTask.id)).filter(ScanTask.status == "running").scalar() or 0
    queued = db.query(func.count(ScanTask.id)).filter(ScanTask.status == "queued").scalar() or 0
    today_completed = db.query(func.count(ScanTask.id)).filter(
        ScanTask.status.in_(["completed", "failed"]),
        ScanTask.completed_at >= today_start,
    ).scalar() or 0

    # Success rate (last 100 completed scans)
    recent_rows = (
        db.query(ScanTask.status, func.count(ScanTask.id))
        .filter(ScanTask.status.in_(["completed", "failed"]))
        .group_by(ScanTask.status)
        .all()
    )
    total_finished = sum(cnt for _, cnt in recent_rows)
    completed_count = next((cnt for s, cnt in recent_rows if s == "completed"), 0)
    success_rate = round(completed_count / total_finished * 100, 1) if total_finished > 0 else 0.0

    return {
        "running": running,
        "queued": queued,
        "today_completed": today_completed,
        "success_rate": success_rate,
    }


# ---------------------------------------------------------------------------
# SLA status
# ---------------------------------------------------------------------------

def get_sla_status(db: Session) -> dict:
    """SLA status: upcoming deadlines and breached vulnerabilities."""
    now = _now()
    warning_threshold = timedelta(hours=24)  # within 24h = warning

    # Breached
    breached_count = db.query(func.count(Vulnerability.id)).filter(
        Vulnerability.sla_breached == True,
        Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
    ).scalar() or 0

    breached_rows = (
        db.query(Vulnerability.id, Vulnerability.title, Vulnerability.severity, Vulnerability.sla_deadline)
        .filter(
            Vulnerability.sla_breached == True,
            Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
        )
        .order_by(Vulnerability.sla_deadline)
        .limit(20)
        .all()
    )

    # Approaching deadline
    approaching_rows = (
        db.query(Vulnerability.id, Vulnerability.title, Vulnerability.severity, Vulnerability.sla_deadline)
        .filter(
            Vulnerability.sla_breached == False,
            Vulnerability.sla_deadline != None,
            Vulnerability.sla_deadline > now,
            Vulnerability.sla_deadline <= now + warning_threshold,
            Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
        )
        .order_by(Vulnerability.sla_deadline)
        .limit(20)
        .all()
    )

    return {
        "breached_count": breached_count,
        "breached": [
            {
                "id": v.id, "title": v.title, "severity": v.severity,
                "sla_deadline": v.sla_deadline.isoformat() if v.sla_deadline else None,
            }
            for v in breached_rows
        ],
        "approaching": [
            {
                "id": v.id, "title": v.title, "severity": v.severity,
                "sla_deadline": v.sla_deadline.isoformat() if v.sla_deadline else None,
            }
            for v in approaching_rows
        ],
    }
