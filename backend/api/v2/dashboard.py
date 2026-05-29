"""Dashboard routes — overview, trends, risk, scans, SLA, WebSocket placeholder."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user
from models.user import User
import services.dashboard as dashboard_svc

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Overview + /stats alias
# ---------------------------------------------------------------------------

@router.get("/overview")
def get_overview(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Global security overview — assets, vulns, score, alerts, scans."""
    return dashboard_svc.get_overview(db)


@router.get("/stats")
def get_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Alias for /overview — global security stats."""
    return dashboard_svc.get_overview(db)


# ---------------------------------------------------------------------------
# Vulnerability trends
# ---------------------------------------------------------------------------

@router.get("/vuln-trend")
def get_vuln_trend(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Vulnerability creation trend by day."""
    return dashboard_svc.get_vuln_trend(db, days)


@router.get("/vuln-trend-by-severity")
def get_vuln_trend_by_severity(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Vulnerability trend broken down by severity per day."""
    return dashboard_svc.get_vuln_trend_by_severity(db, days)


# ---------------------------------------------------------------------------
# Risk distribution
# ---------------------------------------------------------------------------

@router.get("/risk-distribution")
def get_risk_distribution(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Vulnerability risk distribution by severity."""
    return dashboard_svc.get_risk_distribution(db)


# ---------------------------------------------------------------------------
# Top risk assets
# ---------------------------------------------------------------------------

@router.get("/top-assets")
def get_top_assets(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Top N risk assets by weighted vulnerability score."""
    return dashboard_svc.get_top_risk_assets(db, limit)


# ---------------------------------------------------------------------------
# Recent alerts
# ---------------------------------------------------------------------------

@router.get("/recent-alerts")
def get_recent_alerts(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Recent high-severity vulnerability alerts."""
    return dashboard_svc.get_recent_alerts(db, limit)


# ---------------------------------------------------------------------------
# Scan stats
# ---------------------------------------------------------------------------

@router.get("/scan-stats")
def get_scan_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Scan statistics — running, queued, today completed, success rate."""
    return dashboard_svc.get_scan_stats(db)


# ---------------------------------------------------------------------------
# SLA status
# ---------------------------------------------------------------------------

@router.get("/sla-status")
def get_sla_status(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """SLA status — breached and approaching-deadline vulnerabilities."""
    return dashboard_svc.get_sla_status(db)


# ---------------------------------------------------------------------------
# WebSocket placeholder
# ---------------------------------------------------------------------------

@router.websocket("/ws")
async def dashboard_ws(websocket: WebSocket):
    """WebSocket for real-time dashboard updates (placeholder)."""
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
