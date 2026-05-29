import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from sqlalchemy.orm import Session

from models.models import Vulnerability, Alert, AlertRule

CVSS_SLA_DAYS = {
    "critical": 7,
    "high": 14,
    "medium": 30,
    "low": 90,
}


def cvss_to_severity(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    elif cvss >= 7.0:
        return "high"
    elif cvss >= 4.0:
        return "medium"
    elif cvss >= 0.1:
        return "low"
    return "info"


def calculate_sla_deadline(severity: str, sla_priority: str = "medium") -> datetime:
    base_days = CVSS_SLA_DAYS.get(severity, 30)
    if sla_priority == "high":
        base_days = max(1, base_days * 2 // 3)
    elif sla_priority == "low":
        base_days = base_days * 2
    return datetime.now(_BJT) + timedelta(days=base_days)


def recalc_sla(vuln: Vulnerability, new_severity: str | None = None, new_priority: str | None = None):
    now = datetime.now(_BJT)
    severity = new_severity or vuln.severity
    priority = new_priority or vuln.sla_priority

    if vuln.status in ("closed", "verified", "false_positive"):
        vuln.sla_deadline = None
        return

    new_deadline = calculate_sla_deadline(severity, priority)
    if vuln.sla_deadline and vuln.sla_deadline.replace(tzinfo=timezone.utc) > now:
        vuln.sla_deadline = max(vuln.sla_deadline.replace(tzinfo=timezone.utc), new_deadline)
    else:
        vuln.sla_deadline = new_deadline


def _alert_exists(db: Session, vuln_id: str) -> bool:
    cutoff = datetime.now(_BJT) - timedelta(hours=24)
    return db.query(Alert).filter(
        Alert.title.contains(vuln_id),
        Alert.triggered_at >= cutoff,
    ).first() is not None


def _get_or_create_sla_rule(db: Session) -> str:
    rule = db.query(AlertRule).filter(AlertRule.name == "SLA超时自动告警").first()
    if not rule:
        rule = AlertRule(
            id=str(uuid.uuid4()), name="SLA超时自动告警",
            severity="high", channel="webhook", enabled=True, cooldown_minutes=300,
        )
        db.add(rule)
        db.commit()
        db.refresh(rule)
    return rule.id


def check_sla_breaches(db: Session):
    now = datetime.now(_BJT)
    vulns = db.query(Vulnerability).filter(
        Vulnerability.status.in_(["discovered", "confirmed", "fixing"]),
        Vulnerability.sla_deadline != None,
        Vulnerability.sla_deadline < now,
    ).all()

    if not vulns:
        return

    rule_id = _get_or_create_sla_rule(db)

    for v in vulns:
        if _alert_exists(db, v.id):
            continue

        deadline = v.sla_deadline.replace(tzinfo=timezone.utc) if v.sla_deadline.tzinfo is None else v.sla_deadline
        hours_overdue = (now - deadline).total_seconds() / 3600

        if v.risk_score >= 80 or v.severity == "critical":
            alert_sev = "critical"
        else:
            alert_sev = "warning"

        title = f"SLA超时: {v.title}"
        content = f"SLA超时: {v.title} - 已超时 {hours_overdue:.1f}h，优先级 {v.sla_priority}，资产 {v.affected_asset}"

        alert = Alert(
            id=str(uuid.uuid4()), rule_id=rule_id,
            title=title, content=content, severity=alert_sev,
        )
        db.add(alert)

    db.commit()
