from sqlalchemy.orm import Session
from models.models import Vulnerability, Asset

SEVERITY_WEIGHT = {"critical": 20, "high": 15, "medium": 10, "low": 5, "info": 0}
SLA_WEIGHT = {"critical": 15, "high": 10, "medium": 5, "low": 2}
CRITICALITY_WEIGHT = {"critical": 15, "high": 12, "medium": 10, "low": 5, "unknown": 8}


def calculate_risk_score(vuln: Vulnerability, db: Session) -> float:
    cvss_weight = min(vuln.cvss_score or 0, 10) / 10 * 40
    severity_weight = SEVERITY_WEIGHT.get(vuln.severity, 0)
    sla_weight = SLA_WEIGHT.get(vuln.sla_priority, 5)

    asset_weight = 10
    if vuln.affected_asset:
        asset = db.query(Asset).filter(Asset.id == vuln.affected_asset).first()
        if asset:
            asset_weight = CRITICALITY_WEIGHT.get(asset.criticality, 10)

    remediation_bonus = 5 if vuln.remediation and vuln.remediation.strip() else 0

    score = cvss_weight + severity_weight + sla_weight + asset_weight - remediation_bonus
    return round(max(0, min(100, score)), 2)


def recalculate_all(db: Session):
    vulns = db.query(Vulnerability).all()
    for v in vulns:
        v.risk_score = calculate_risk_score(v, db)
    db.commit()
