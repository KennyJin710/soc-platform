from fastapi import APIRouter, Depends, WebSocket
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))

from core.database import get_db
from core.rbac import require_role
from models.models import User, Asset, Vulnerability, Alert, ScanTask

router = APIRouter(tags=["dashboard"])


@router.get("/overview")
def overview(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    total_assets = db.query(func.count(Asset.id)).scalar() or 0
    online_assets = db.query(func.count(Asset.id)).filter(Asset.status == "online").scalar() or 0
    offline_assets = total_assets - online_assets
    total_vulns = db.query(func.count(Vulnerability.id)).scalar() or 0
    critical_vulns = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "critical").scalar() or 0
    high_vulns = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "high").scalar() or 0
    medium_vulns = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "medium").scalar() or 0
    low_vulns = db.query(func.count(Vulnerability.id)).filter(Vulnerability.severity == "low").scalar() or 0
    active_alerts = db.query(func.count(Alert.id)).filter(Alert.status == "active").scalar() or 0
    total_scans = db.query(func.count(ScanTask.id)).scalar() or 0
    today = datetime.now(_BJT).date()
    today_scans = db.query(func.count(ScanTask.id)).filter(func.date(ScanTask.created_at) == today).scalar() or 0
    running_scans = db.query(func.count(ScanTask.id)).filter(ScanTask.status.in_(["running", "pending"])).scalar() or 0
    completed_scans = db.query(func.count(ScanTask.id)).filter(ScanTask.status == "completed").scalar() or 0
    repair_rate = round(completed_scans / total_scans * 100, 1) if total_scans > 0 else 0
    fixed_vulns = db.query(func.count(Vulnerability.id)).filter(
        Vulnerability.status.in_(["fixed", "verified", "closed"])
    ).scalar() or 0
    sla_breached = db.query(func.count(Vulnerability.id)).filter(
        Vulnerability.status.in_(["open", "confirmed", "fixing"]),
        Vulnerability.sla_deadline != None,
        Vulnerability.sla_deadline < datetime.now(_BJT),
    ).scalar() or 0

    score = 100
    if total_vulns > 0:
        # CVSS 加权：critical=10, high=7, medium=4, low=1
        cvss_sum = critical_vulns * 10 + high_vulns * 7 + medium_vulns * 4 + low_vulns * 1
        cvss_max = total_vulns * 10
        raw_score = 1 - (cvss_sum / cvss_max)
        score = int(raw_score * 100)
    score = max(0, score)
    if total_assets > 0:
        score = int(score * (online_assets / total_assets))
    fix_rate = (fixed_vulns / total_vulns) if total_vulns > 0 else 1.0
    score = int(score * (0.6 + 0.4 * fix_rate))
    score = max(0, score - sla_breached * 5)
    score = min(score, 100)

    by_type = dict(db.query(Asset.asset_type, func.count(Asset.id)).group_by(Asset.asset_type).all())
    by_dc = dict(db.query(Asset.location, func.count(Asset.id)).filter(Asset.location.isnot(None)).group_by(Asset.location).all())
    recent_assets = [
        {"id": a.id, "name": a.hostname or a.ip_address, "type": a.asset_type, "status": a.status}
        for a in db.query(Asset).order_by(Asset.created_at.desc()).limit(5).all()
    ]

    trend_dates, trend_counts = [], []
    for i in range(29, -1, -1):
        day = datetime.now(_BJT) - timedelta(days=i)
        trend_dates.append(day.strftime("%Y-%m-%d"))
        trend_counts.append(db.query(func.count(Vulnerability.id)).filter(func.date(Vulnerability.created_at) == day.date()).scalar() or 0)

    top_rows = (
        db.query(Asset, func.count(Vulnerability.id).label("vuln_count"))
        .outerjoin(Vulnerability, Vulnerability.affected_asset == Asset.id)
        .group_by(Asset.id).order_by(func.count(Vulnerability.id).desc()).limit(5).all()
    )
    top_risk_assets = [{"name": r[0].hostname or r[0].ip_address, "risk_score": r[1]} for r in top_rows]

    return {
        "assets": {"total": total_assets, "online": online_assets, "offline": offline_assets, "by_type": by_type, "by_datacenter": by_dc},
        "vulnerabilities": {"total": total_vulns, "critical": critical_vulns, "high": high_vulns, "medium": medium_vulns, "low": low_vulns},
        "security_score": score,
        "trend": {"dates": trend_dates, "vulnerabilities": trend_counts},
        "top_risk_assets": top_risk_assets,
        "recent_assets": recent_assets,
        "active_alerts": active_alerts,
        "total_scans": total_scans,
        "running_scans": running_scans,
        "completed_scans": completed_scans,
        "repair_rate": repair_rate,
        "sla_breached_count": sla_breached,
        "fix_rate": round(fix_rate * 100, 1),
    }


@router.get("/vuln-trend")
def vuln_trend(days: int = 30, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    start = (datetime.now(_BJT) - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    rows = (
        db.query(func.date(Vulnerability.created_at), func.count(Vulnerability.id))
        .filter(Vulnerability.created_at >= start)
        .group_by(func.date(Vulnerability.created_at))
        .all()
    )
    count_by_date = {str(r[0]): r[1] for r in rows}
    result = []
    for i in range(days - 1, -1, -1):
        day = datetime.now(_BJT) - timedelta(days=i)
        result.append({"date": day.strftime("%Y-%m-%d"), "count": count_by_date.get(str(day.date()), 0)})
    return result


@router.get("/vuln-trend-by-severity")
def vuln_trend_by_severity(days: int = 30, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    """Return daily vulnerability counts grouped by severity level."""
    start = (datetime.now(_BJT) - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    rows = (
        db.query(
            func.date(Vulnerability.created_at),
            Vulnerability.severity,
            func.count(Vulnerability.id),
        )
        .filter(Vulnerability.created_at >= start)
        .group_by(func.date(Vulnerability.created_at), Vulnerability.severity)
        .all()
    )
    # Build lookup: {(date_str, severity): count}
    lookup = {(str(r[0]), r[1]): r[2] for r in rows}
    dates = []
    critical, high, medium, low = [], [], [], []
    for i in range(days - 1, -1, -1):
        day = datetime.now(_BJT) - timedelta(days=i)
        ds = str(day.date())
        dates.append(day.strftime("%Y-%m-%d"))
        critical.append(lookup.get((ds, "critical"), 0))
        high.append(lookup.get((ds, "high"), 0))
        medium.append(lookup.get((ds, "medium"), 0))
        low.append(lookup.get((ds, "low"), 0))
    return {"dates": dates, "critical": critical, "high": high, "medium": medium, "low": low}


@router.get("/risk-distribution")
def risk_distribution(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    rows = db.query(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity).all()
    return [{"severity": r[0], "count": r[1]} for r in rows]


@router.get("/top-assets")
def top_assets(limit: int = 10, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    rows = (
        db.query(Asset, func.count(Vulnerability.id).label("vuln_count"))
        .outerjoin(Vulnerability, Vulnerability.affected_asset == Asset.id)
        .group_by(Asset.id)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(limit)
        .all()
    )
    return [{"id": r[0].id, "ip_address": r[0].ip_address, "hostname": r[0].hostname, "vulnerability_count": r[1]} for r in rows]


@router.get("/recent-alerts")
def recent_alerts(limit: int = 10, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    alerts = db.query(Alert).order_by(Alert.triggered_at.desc()).limit(limit).all()
    return [
        {"id": a.id, "title": a.title, "severity": a.severity, "status": a.status, "triggered_at": a.triggered_at.isoformat()}
        for a in alerts
    ]


@router.get("/attack-chain")
def attack_chain(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    from services.attack_chain import build_attack_chains
    chains = build_attack_chains(db, hours)
    return {"chains": chains}


@router.get("/geo-attacks")
def geo_attacks(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    from services.attack_chain import get_geo_attacks
    attacks = get_geo_attacks(db, hours)
    return {"attacks": attacks}


@router.get("/realtime-stats")
def realtime_stats(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    from services.attack_chain import get_realtime_stats
    return get_realtime_stats(db)


@router.websocket("/ws/dashboard")
async def dashboard_ws(websocket: WebSocket):
    import asyncio
    import jwt
    from starlette.websockets import WebSocketDisconnect
    from core.database import SessionLocal
    from core.config import SECRET_KEY
    from core.rbac import ROLE_HIERARCHY
    from models.models import User

    # Authenticate via query param ?token=... or header
    token = websocket.query_params.get("token") or websocket.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        await websocket.close(code=4001, reason="Missing authentication token")
        return
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        if payload.get("type") != "access":
            await websocket.close(code=4003, reason="Invalid token type")
            return
        user_role = payload.get("role", "")
        user_level = ROLE_HIERARCHY.get(user_role, 0)
        if user_level < ROLE_HIERARCHY.get("viewer", 1):
            await websocket.close(code=4003, reason="Insufficient permissions")
            return
    except jwt.ExpiredSignatureError:
        await websocket.close(code=4003, reason="Token expired")
        return
    except jwt.InvalidTokenError:
        await websocket.close(code=4003, reason="Invalid token")
        return

    await websocket.accept()
    try:
        while True:
            db = SessionLocal()
            try:
                from services.attack_chain import get_realtime_stats, get_recent_alerts_stream
                stats = get_realtime_stats(db)
                alerts = get_recent_alerts_stream(db, 20)
                await websocket.send_json({"type": "realtime_update", "data": {"stats": stats, "alerts": alerts}})
            finally:
                db.close()
            await asyncio.sleep(5)
    except WebSocketDisconnect:
        pass
