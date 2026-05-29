import logging
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from sqlalchemy.orm import Session
from sqlalchemy import func

from models.models import Asset, Vulnerability, ScanResult, AssetCriticalityScore

logger = logging.getLogger(__name__)

BASE_WEIGHTS = {
    "database": 35, "server": 30, "network_device": 25, "firewall": 25,
    "router": 25, "switch": 25, "workstation": 15, "terminal": 15,
    "iot": 10, "application": 20, "storage": 25,
}

BUSINESS_WEIGHTS = {
    "core": 20, "核心业务": 20, "support": 15, "支撑系统": 15,
    "general": 10, "一般": 10, "dev": 8, "test": 5,
}

HIGH_RISK_PORTS = {22, 23, 445, 3389, 5900, 6379, 27017, 1433, 3306, 5432, 8080, 9200, 11211, 5555}


def calculate_asset_score(db: Session, asset: Asset, existing: AssetCriticalityScore = None):
    asset_type = asset.asset_type or "server"
    base = min(40, BASE_WEIGHTS.get(asset_type, 20))

    vulns = db.query(Vulnerability).filter(
        Vulnerability.affected_asset == asset.id,
        Vulnerability.status.notin_(["closed", "false_positive"])
    ).all()
    vuln_count = len(vulns)
    cvss_sum = sum(v.cvss_score or 0 for v in vulns)
    vuln_risk = min(25, min(vuln_count * 3, 15) + min(cvss_sum * 1.5, 10))

    bu = asset.business_unit or "general"
    biz_impact = BUSINESS_WEIGHTS.get(bu, 10)
    if existing and existing.business_weight_override is not None:
        biz_impact = existing.business_weight_override

    open_ports = db.query(func.count(func.distinct(ScanResult.port))).filter(
        ScanResult.ip == asset.ip_address, ScanResult.state == "open"
    ).scalar() or 0

    high_risk_services = db.query(func.count(func.distinct(ScanResult.port))).filter(
        ScanResult.ip == asset.ip_address, ScanResult.state == "open",
        ScanResult.port.in_(HIGH_RISK_PORTS)
    ).scalar() or 0

    if existing and existing.exposure_override is not None:
        exposure = existing.exposure_override
    else:
        exposure = min(15, min(open_ports * 0.5, 5) + min(high_risk_services * 2, 7) +
                       (3 if asset.status == "active" else 0))

    total = round(base + vuln_risk + biz_impact + exposure, 1)
    if total <= 30:
        rating = "low"
    elif total <= 60:
        rating = "medium"
    elif total <= 80:
        rating = "high"
    else:
        rating = "critical"

    now = datetime.now(_BJT)
    if existing:
        existing.base_score = base
        existing.vuln_risk_score = vuln_risk
        existing.business_impact_score = biz_impact
        existing.exposure_score = exposure
        existing.total_score = total
        existing.rating = rating
        existing.calculated_at = now
        existing.last_calculated_at = now
        return existing

    return AssetCriticalityScore(
        asset_id=asset.id, base_score=base, vuln_risk_score=vuln_risk,
        business_impact_score=biz_impact, exposure_score=exposure,
        total_score=total, rating=rating,
        calculated_at=now, last_calculated_at=now,
    )


def recalculate_all(db: Session):
    assets = db.query(Asset).filter(Asset.status != "deleted").all()
    updated = 0
    for asset in assets:
        existing = db.query(AssetCriticalityScore).filter(
            AssetCriticalityScore.asset_id == asset.id).first()
        score = calculate_asset_score(db, asset, existing)
        if not existing:
            db.add(score)
        updated += 1
    db.commit()
    logger.info("Recalculated criticality for %d assets", updated)
    return {"updated": updated}


def get_scores(db: Session, sort_by: str = "score", order: str = "desc",
               business_unit: str = None, rating: str = None,
               page: int = 1, page_size: int = 50):
    query = db.query(Asset, AssetCriticalityScore).outerjoin(
        AssetCriticalityScore, Asset.id == AssetCriticalityScore.asset_id
    ).filter(Asset.status != "deleted")

    if business_unit:
        query = query.filter(Asset.business_unit == business_unit)
    if rating:
        query = query.filter(AssetCriticalityScore.rating == rating)

    total = query.count()
    sort_col = AssetCriticalityScore.total_score if sort_by == "score" else Asset.business_unit
    if order == "asc":
        query = query.order_by(sort_col.asc())
    else:
        query = query.order_by(sort_col.desc())

    items = query.offset((page - 1) * page_size).limit(page_size).all()
    result = []
    for asset, score in items:
        result.append({
            "asset_id": asset.id, "name": asset.hostname or asset.ip_address,
            "ip": asset.ip_address, "type": asset.asset_type,
            "business_unit": asset.business_unit,
            "total_score": score.total_score if score else 0,
            "rating": score.rating if score else "medium",
            "base_score": score.base_score if score else 0,
            "vuln_risk_score": score.vuln_risk_score if score else 0,
            "business_impact_score": score.business_impact_score if score else 0,
            "exposure_score": score.exposure_score if score else 0,
        })
    return {"total": total, "items": result, "page": page, "page_size": page_size}


def get_asset_score_detail(db: Session, asset_id: str):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return None

    score = db.query(AssetCriticalityScore).filter(
        AssetCriticalityScore.asset_id == asset_id).first()

    vuln_count = db.query(func.count(Vulnerability.id)).filter(
        Vulnerability.affected_asset == asset_id,
        Vulnerability.status.notin_(["closed", "false_positive"])
    ).scalar() or 0

    critical_vulns = db.query(Vulnerability).filter(
        Vulnerability.affected_asset == asset_id,
        Vulnerability.severity.in_(["critical", "high"]),
        Vulnerability.status.notin_(["closed", "false_positive"])
    ).limit(5).all()

    open_ports = db.query(func.count(func.distinct(ScanResult.port))).filter(
        ScanResult.asset_id == asset_id, ScanResult.state == "open"
    ).scalar() or 0

    return {
        "asset": {"id": asset.id, "name": asset.hostname or asset.ip_address,
                  "ip": asset.ip_address, "type": asset.asset_type,
                  "business_unit": asset.business_unit, "status": asset.status},
        "score": {
            "base_score": score.base_score if score else 0,
            "vuln_risk_score": score.vuln_risk_score if score else 0,
            "business_impact_score": score.business_impact_score if score else 0,
            "exposure_score": score.exposure_score if score else 0,
            "total_score": score.total_score if score else 0,
            "rating": score.rating if score else "medium",
            "manual_override": score.manual_override if score else False,
            "last_calculated_at": score.last_calculated_at.isoformat() if score and score.last_calculated_at else None,
        },
        "details": {
            "vulnerability_count": vuln_count,
            "open_ports": open_ports,
            "critical_vulns": [{"id": v.id, "title": v.title, "cve_id": v.cve_id,
                                "severity": v.severity, "cvss_score": v.cvss_score} for v in critical_vulns],
        },
    }


def get_distribution(db: Session):
    all_scores = db.query(AssetCriticalityScore).all()
    dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    total = len(all_scores)
    for s in all_scores:
        dist[s.rating] = dist.get(s.rating, 0) + 1

    total_assets = db.query(Asset).filter(Asset.status != "deleted").count()
    unscored = total_assets - total

    return {
        "distribution": dist, "total_scored": total, "total_assets": total_assets,
        "unscored": unscored,
        "percentages": {k: round(v / total * 100, 1) if total else 0 for k, v in dist.items()},
    }


def update_score_override(db: Session, asset_id: str, business_weight: float = None,
                          exposure_override: float = None):
    score = db.query(AssetCriticalityScore).filter(
        AssetCriticalityScore.asset_id == asset_id).first()
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not score and not asset:
        return None

    if not score:
        score = calculate_asset_score(db, asset)
        db.add(score)
        db.flush()

    score.manual_override = True
    if business_weight is not None:
        score.business_weight_override = business_weight
    if exposure_override is not None:
        score.exposure_override = exposure_override

    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if asset:
        score = calculate_asset_score(db, asset, score)

    db.commit()
    db.refresh(score)
    return score
