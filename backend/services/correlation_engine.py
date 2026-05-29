import uuid
import logging
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from collections import defaultdict
from typing import List, Dict, Optional, Any

from sqlalchemy.orm import Session
from models.models import (
    Asset, Vulnerability, Alert, EventAggregation,
    CorrelationRule, CorrelationResult,
)

logger = logging.getLogger(__name__)

SEVERITY_MAP = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}

ATTACK_CHAIN_PATTERNS = [
    {"name": "侦察→漏洞利用→权限提升", "steps": ["recon", "exploit", "privilege_escalation"]},
    {"name": "钓鱼→初始访问→横向移动", "steps": ["phishing", "initial_access", "lateral_movement"]},
    {"name": "扫描→漏洞利用→数据泄露", "steps": ["scan", "exploit", "exfiltration"]},
    {"name": "暴力破解→凭证窃取→持久化", "steps": ["brute_force", "credential_access", "persistence"]},
]

ALERT_SOURCE_CATEGORY = {
    "ids": "recon", "waf": "exploit", "firewall": "recon",
    "siem": "detection", "edr": "privilege_escalation",
    "honeypot": "recon", "dlp": "exfiltration", "nids": "exploit",
}


def _severity_weight(severity: str) -> float:
    return SEVERITY_MAP.get(severity, 1)


def _compute_temporal_score(t1: Optional[datetime], t2: Optional[datetime], window_hours: int = 24) -> float:
    if not t1 or not t2:
        return 0.0
    diff = abs((t1 - t2).total_seconds()) / 3600
    if diff <= window_hours:
        return 1.0 - (diff / (window_hours * 2))
    return max(0.0, 0.3 - (diff - window_hours) / 168)


def _match_condition(entity: Any, condition: Dict[str, Any]) -> bool:
    field = condition.get("field", "")
    op = condition.get("op", "eq")
    value = condition.get("value", "")
    actual = getattr(entity, field, None)
    if actual is None:
        return False
    if isinstance(actual, (list, dict)):
        actual_str = str(actual).lower()
        value_str = str(value).lower()
        if op == "contains":
            return value_str in actual_str
        return actual_str == value_str
    if op == "eq":
        return str(actual).lower() == str(value).lower()
    elif op == "contains":
        return str(value).lower() in str(actual).lower()
    elif op == "in":
        return str(actual).lower() in [str(v).lower() for v in (value if isinstance(value, list) else [value])]
    elif op == "gte":
        try:
            return float(actual) >= float(value)
        except (ValueError, TypeError):
            return False
    elif op == "lte":
        try:
            return float(actual) <= float(value)
        except (ValueError, TypeError):
            return False
    return False


# ─── Asset ↔ Vulnerability ───

def _correlate_asset_vuln(db: Session, rule: Optional[CorrelationRule] = None) -> List[CorrelationResult]:
    results = []
    assets = db.query(Asset).filter(Asset.status != "retired").all()
    vulns = db.query(Vulnerability).filter(Vulnerability.status != "closed").all()

    asset_map = {a.id: a for a in assets}
    vuln_by_asset = defaultdict(list)
    for v in vulns:
        if v.affected_asset:
            vuln_by_asset[v.affected_asset].append(v)

    for asset in assets:
        for vuln in vuln_by_asset.get(asset.id, []):
            shared = []
            score = 0.0

            score += 0.3 * _severity_weight(vuln.severity) / 10

            if asset.criticality in ("critical", "high") and vuln.severity in ("critical", "high"):
                shared.append({"attr": "criticality_match", "value": asset.criticality})
                score += 0.25

            if rule and rule.conditions:
                matched = all(_match_condition(asset, c) or _match_condition(vuln, c) for c in rule.conditions)
                if not matched:
                    continue
                if rule.weight:
                    score *= rule.weight

            score = min(score, 1.0)
            result = CorrelationResult(
                id=str(uuid.uuid4()),
                source_type="asset", source_id=asset.id,
                target_type="vulnerability", target_id=vuln.id,
                correlation_score=round(score, 4),
                correlation_type="rule" if rule else "auto",
                rule_id=rule.id if rule else None,
                shared_attributes=shared,
                temporal_score=0.0,
                extra_data={"asset_ip": asset.ip_address, "vuln_title": vuln.title, "cve": vuln.cve_id},
            )
            results.append(result)
    return results


# ─── Asset ↔ Alert ───

def _correlate_asset_alert(db: Session, rule: Optional[CorrelationRule] = None,
                           time_start: Optional[datetime] = None,
                           time_end: Optional[datetime] = None) -> List[CorrelationResult]:
    results = []
    assets = db.query(Asset).filter(Asset.status != "retired").all()
    query = db.query(Alert)
    if time_start:
        query = query.filter(Alert.triggered_at >= time_start)
    if time_end:
        query = query.filter(Alert.triggered_at <= time_end)
    alerts = query.filter(Alert.status != "false_positive").all()

    for asset in assets:
        for alert in alerts:
            affected = False
            if asset.ip_address and asset.ip_address in (alert.content or "") + " " + alert.title:
                affected = True
            if alert.aggregation_id:
                agg = db.query(EventAggregation).filter(EventAggregation.id == alert.aggregation_id).first()
                if agg and agg.affected_assets and asset.id in agg.affected_assets:
                    affected = True
            if not affected:
                if asset.ip_address not in alert.title and asset.ip_address not in (alert.content or ""):
                    continue

            shared = []
            score = 0.0

            score += 0.3 * _severity_weight(alert.severity) / 10

            temporal = _compute_temporal_score(alert.triggered_at, datetime.now(_BJT), 24)
            if temporal > 0.5:
                shared.append({"attr": "recent_alert", "value": alert.triggered_at.isoformat()})
            score += 0.2 * temporal

            if asset.criticality in ("critical", "high") and alert.severity in ("critical", "high"):
                shared.append({"attr": "critical_asset_high_severity", "value": alert.severity})
                score += 0.2

            if rule and rule.conditions:
                matched = all(_match_condition(asset, c) or _match_condition(alert, c) for c in rule.conditions)
                if not matched:
                    continue
                if rule.weight:
                    score *= rule.weight

            score = min(score, 1.0)
            result = CorrelationResult(
                id=str(uuid.uuid4()),
                source_type="asset", source_id=asset.id,
                target_type="alert", target_id=alert.id,
                correlation_score=round(score, 4),
                correlation_type="rule" if rule else "auto",
                rule_id=rule.id if rule else None,
                shared_attributes=shared,
                temporal_score=round(temporal, 4),
                extra_data={"asset_ip": asset.ip_address, "alert_title": alert.title},
            )
            results.append(result)
    return results


# ─── Vulnerability ↔ Alert ───

def _correlate_vuln_alert(db: Session, rule: Optional[CorrelationRule] = None,
                          time_start: Optional[datetime] = None,
                          time_end: Optional[datetime] = None) -> List[CorrelationResult]:
    results = []
    vulns = db.query(Vulnerability).filter(Vulnerability.status != "closed").all()
    query = db.query(Alert)
    if time_start:
        query = query.filter(Alert.triggered_at >= time_start)
    if time_end:
        query = query.filter(Alert.triggered_at <= time_end)
    alerts = query.filter(Alert.status != "false_positive").all()

    for vuln in vulns:
        for alert in alerts:
            shared = []
            score = 0.0
            content = (alert.content or "") + " " + alert.title

            if vuln.cve_id and vuln.cve_id.upper() in content.upper():
                shared.append({"attr": "cve_mentioned", "value": vuln.cve_id})
                score += 0.4

            if vuln.affected_asset and vuln.affected_asset == asset.id:
                    shared.append({"attr": "shared_asset", "value": vuln.affected_asset})
                    score += 0.3

            if vuln.severity == alert.severity:
                shared.append({"attr": "severity_match", "value": vuln.severity})
                score += 0.15

            if score == 0:
                continue

            temporal = _compute_temporal_score(alert.triggered_at, datetime.now(_BJT), 72)
            score += 0.15 * temporal

            if rule and rule.conditions:
                matched = all(_match_condition(vuln, c) or _match_condition(alert, c) for c in rule.conditions)
                if not matched:
                    continue
                if rule.weight:
                    score *= rule.weight

            score = min(score, 1.0)
            result = CorrelationResult(
                id=str(uuid.uuid4()),
                source_type="vulnerability", source_id=vuln.id,
                target_type="alert", target_id=alert.id,
                correlation_score=round(score, 4),
                correlation_type="rule" if rule else "auto",
                rule_id=rule.id if rule else None,
                shared_attributes=shared,
                temporal_score=round(temporal, 4),
                extra_data={"vuln_title": vuln.title, "alert_title": alert.title},
            )
            results.append(result)
    return results


# ─── Temporal / Attack Chain Analysis ───

def _analyze_temporal(db: Session, asset_id: Optional[str] = None,
                      time_start: Optional[datetime] = None,
                      time_end: Optional[datetime] = None) -> List[Dict[str, Any]]:
    query = db.query(Alert).filter(Alert.status != "false_positive")
    if asset_id:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if asset:
            query = query.filter(
                (Alert.title.contains(asset.ip_address)) | (Alert.content.contains(asset.ip_address))
            )
    if time_start:
        query = query.filter(Alert.triggered_at >= time_start)
    if time_end:
        query = query.filter(Alert.triggered_at <= time_end)
    alerts = query.order_by(Alert.triggered_at.asc()).all()

    chains = []
    for pattern in ATTACK_CHAIN_PATTERNS:
        matched_steps = []
        for alert in alerts:
            source = (alert.source or "").lower()
            category = ALERT_SOURCE_CATEGORY.get(source, "unknown")
            content_lower = (alert.content or "").lower()
            title_lower = alert.title.lower()

            step_match = None
            for i, step in enumerate(pattern["steps"]):
                if step in category or step.replace("_", " ") in content_lower or step.replace("_", " ") in title_lower:
                    step_match = i
                    break

            if step_match is not None and (not matched_steps or step_match > matched_steps[-1]["step_index"]):
                matched_steps.append({
                    "step_index": step_match,
                    "alert_id": alert.id,
                    "title": alert.title,
                    "severity": alert.severity,
                    "triggered_at": alert.triggered_at.isoformat() if alert.triggered_at else None,
                    "source": alert.source,
                })

        if len(matched_steps) >= 2:
            score = len(matched_steps) / len(pattern["steps"])
            chains.append({
                "pattern_name": pattern["name"],
                "matched_steps": matched_steps,
                "match_ratio": round(score, 2),
                "total_steps": len(pattern["steps"]),
            })

    chains.sort(key=lambda x: x["match_ratio"], reverse=True)
    return chains


def _deduplicate_results(results: List[CorrelationResult], db: Session) -> List[CorrelationResult]:
    seen = set()
    unique = []
    for r in results:
        key = (r.source_type, r.source_id, r.target_type, r.target_id)
        existing = db.query(CorrelationResult).filter(
            CorrelationResult.source_type == key[0],
            CorrelationResult.source_id == key[1],
            CorrelationResult.target_type == key[2],
            CorrelationResult.target_id == key[3],
        ).first()
        if existing:
            if r.correlation_score > existing.correlation_score:
                existing.correlation_score = r.correlation_score
                existing.shared_attributes = r.shared_attributes
                existing.temporal_score = r.temporal_score
                existing.extra_data = r.extra_data
                existing.rule_id = r.rule_id
                existing.correlation_type = r.correlation_type
            unique.append(existing)
            seen.add(key)
        elif key not in seen:
            unique.append(r)
            seen.add(key)
    return unique


# ─── Public API ───

def run_correlation(db: Session, asset_id: Optional[str] = None,
                    vuln_id: Optional[str] = None,
                    alert_id: Optional[str] = None,
                    time_range: Optional[str] = None) -> Dict[str, Any]:
    time_start = None
    time_end = None
    if time_range:
        parts = time_range.split(",")
        if len(parts) == 2:
            try:
                time_start = datetime.fromisoformat(parts[0].strip())
                time_end = datetime.fromisoformat(parts[1].strip())
            except ValueError:
                pass

    rules = db.query(CorrelationRule).filter(CorrelationRule.is_active == True).all()
    all_results = []

    type_filter = None
    if asset_id:
        type_filter = "asset"
    elif vuln_id:
        type_filter = "vulnerability"
    elif alert_id:
        type_filter = "alert"

    if type_filter != "alert" and type_filter != "vulnerability":
        if rules:
            for rule in rules:
                if rule.rule_type == "asset_vuln":
                    all_results.extend(_correlate_asset_vuln(db, rule))
        else:
            all_results.extend(_correlate_asset_vuln(db))

    if type_filter != "vulnerability":
        if rules:
            for rule in rules:
                if rule.rule_type == "asset_alert":
                    all_results.extend(_correlate_asset_alert(db, rule, time_start, time_end))
        else:
            all_results.extend(_correlate_asset_alert(db, time_start=time_start, time_end=time_end))

    if type_filter != "asset":
        if rules:
            for rule in rules:
                if rule.rule_type == "vuln_alert":
                    all_results.extend(_correlate_vuln_alert(db, rule, time_start, time_end))
        else:
            all_results.extend(_correlate_vuln_alert(db, time_start=time_start, time_end=time_end))

    all_results = _deduplicate_results(all_results, db)

    for r in all_results:
        if not db.query(CorrelationResult).filter(CorrelationResult.id == r.id).first():
            db.add(r)
    db.commit()

    if asset_id:
        all_results = [r for r in all_results if r.source_id == asset_id and r.source_type == "asset"]
    if vuln_id:
        all_results = [r for r in all_results if r.source_id == vuln_id and r.source_type == "vulnerability"]
    if alert_id:
        all_results = [r for r in all_results if r.source_id == alert_id and r.source_type == "alert"]

    all_results.sort(key=lambda x: x.correlation_score, reverse=True)

    chains = _analyze_temporal(db, asset_id, time_start, time_end)

    stats = {
        "total_correlations": len(all_results),
        "avg_score": round(sum(r.correlation_score for r in all_results) / max(len(all_results), 1), 4),
        "high_score_count": sum(1 for r in all_results if r.correlation_score >= 0.7),
        "medium_score_count": sum(1 for r in all_results if 0.4 <= r.correlation_score < 0.7),
        "low_score_count": sum(1 for r in all_results if r.correlation_score < 0.4),
        "attack_chains_detected": len(chains),
    }

    return {
        "results": [
            {
                "id": r.id,
                "source_type": r.source_type,
                "source_id": r.source_id,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "correlation_score": r.correlation_score,
                "correlation_type": r.correlation_type,
                "rule_id": r.rule_id,
                "shared_attributes": r.shared_attributes,
                "temporal_score": r.temporal_score,
                "extra_data": r.extra_data,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in all_results[:200]
        ],
        "attack_chains": chains,
        "statistics": stats,
    }


def build_graph_data(db: Session, min_score: float = 0.1,
                     asset_id: Optional[str] = None) -> Dict[str, Any]:
    query = db.query(CorrelationResult).filter(CorrelationResult.correlation_score >= min_score)
    if asset_id:
        query = query.filter(
            (CorrelationResult.source_type == "asset") & (CorrelationResult.source_id == asset_id)
            | (CorrelationResult.target_type == "asset") & (CorrelationResult.target_id == asset_id)
        )
    results = query.all()

    node_map = {}

    def _add_node(ntype: str, nid: str):
        key = f"{ntype}:{nid}"
        if key not in node_map:
            node_map[key] = {"id": key, "type": ntype, "db_id": nid}

    for r in results:
        _add_node(r.source_type, r.source_id)
        _add_node(r.target_type, r.target_id)

    assets = {a.id: a for a in db.query(Asset).filter(
        Asset.id.in_([n["db_id"] for n in node_map.values() if n["type"] == "asset"])
    ).all()} if any(n["type"] == "asset" for n in node_map.values()) else {}

    vulns = {v.id: v for v in db.query(Vulnerability).filter(
        Vulnerability.id.in_([n["db_id"] for n in node_map.values() if n["type"] == "vulnerability"])
    ).all()} if any(n["type"] == "vulnerability" for n in node_map.values()) else {}

    alerts_map = {a.id: a for a in db.query(Alert).filter(
        Alert.id.in_([n["db_id"] for n in node_map.values() if n["type"] == "alert"])
    ).all()} if any(n["type"] == "alert" for n in node_map.values()) else {}

    type_colors = {"asset": "#409EFF", "vulnerability": "#F56C6C", "alert": "#E6A23C"}
    type_symbols = {"asset": "circle", "vulnerability": "diamond", "alert": "triangle"}

    nodes = []
    for key, node in node_map.items():
        ntype = node["type"]
        nid = node["db_id"]
        label = ""
        symbol_size = 30
        if ntype == "asset" and nid in assets:
            a = assets[nid]
            label = f"{a.ip_address}\n{a.hostname or a.asset_type}"
            symbol_size = 20 + SEVERITY_MAP.get(a.criticality, 5) * 2
        elif ntype == "vulnerability" and nid in vulns:
            v = vulns[nid]
            label = f"{v.cve_id or v.title[:30]}"
            symbol_size = 15 + _severity_weight(v.severity) * 2
        elif ntype == "alert" and nid in alerts_map:
            a = alerts_map[nid]
            label = a.title[:40]
            symbol_size = 15 + _severity_weight(a.severity) * 2

        nodes.append({
            "id": key,
            "name": label or key,
            "symbolSize": symbol_size,
            "category": ["asset", "vulnerability", "alert"].index(ntype),
            "itemStyle": {"color": type_colors.get(ntype, "#999")},
            "symbol": type_symbols.get(ntype, "circle"),
            "type": ntype,
            "db_id": nid,
        })

    edges = []
    for r in results:
        src = f"{r.source_type}:{r.source_id}"
        tgt = f"{r.target_type}:{r.target_id}"
        edges.append({
            "source": src,
            "target": tgt,
            "lineStyle": {"width": max(1, r.correlation_score * 5), "curveness": 0.2},
            "value": r.correlation_score,
        })

    categories = [
        {"name": "资产", "itemStyle": {"color": "#409EFF"}},
        {"name": "漏洞", "itemStyle": {"color": "#F56C6C"}},
        {"name": "告警", "itemStyle": {"color": "#E6A23C"}},
    ]

    return {"nodes": nodes, "edges": edges, "categories": categories}


def get_asset_timeline(db: Session, asset_id: str,
                       time_start: Optional[datetime] = None,
                       time_end: Optional[datetime] = None) -> List[Dict[str, Any]]:
    timeline = []

    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if asset:
        timeline.append({
            "time": asset.created_at.isoformat() if asset.created_at else None,
            "event_type": "asset_created",
            "title": f"资产录入: {asset.ip_address}",
            "severity": "info",
            "detail": f"类型: {asset.asset_type}, 主机名: {asset.hostname or 'N/A'}",
        })

    vulns = db.query(Vulnerability).filter(Vulnerability.affected_asset == asset_id)
    if time_start:
        vulns = vulns.filter(Vulnerability.created_at >= time_start)
    if time_end:
        vulns = vulns.filter(Vulnerability.created_at <= time_end)
    for v in vulns.all():
        timeline.append({
            "time": v.created_at.isoformat() if v.created_at else None,
            "event_type": "vulnerability",
            "title": f"漏洞发现: {v.title}",
            "severity": v.severity,
            "detail": f"CVE: {v.cve_id or 'N/A'}, CVSS: {v.cvss_score}, 状态: {v.status}",
            "vuln_id": v.id,
        })

    alert_query = db.query(Alert).filter(Alert.status != "false_positive")
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if asset:
        alert_query = alert_query.filter(
            (Alert.title.contains(asset.ip_address)) | (Alert.content.contains(asset.ip_address))
        )
    if time_start:
        alert_query = alert_query.filter(Alert.triggered_at >= time_start)
    if time_end:
        alert_query = alert_query.filter(Alert.triggered_at <= time_end)
    alerts = alert_query.all()
    if not alerts:
        alerts = db.query(Alert).filter(
            (Alert.title.contains(asset.ip_address) if asset else False)
        ).all()

    for a in alerts:
        timeline.append({
            "time": a.triggered_at.isoformat() if a.triggered_at else None,
            "event_type": "alert",
            "title": a.title,
            "severity": a.severity,
            "detail": a.content[:200] if a.content else "",
            "alert_id": a.id,
        })

    correlation_results = db.query(CorrelationResult).filter(
        (CorrelationResult.source_type == "asset") & (CorrelationResult.source_id == asset_id)
    ).all()
    for cr in correlation_results:
        timeline.append({
            "time": cr.created_at.isoformat() if cr.created_at else None,
            "event_type": "correlation",
            "title": f"关联发现: {cr.target_type}",
            "severity": "info",
            "detail": f"关联分数: {cr.correlation_score}, 类型: {cr.correlation_type}",
            "result_id": cr.id,
        })

    timeline.sort(key=lambda x: x.get("time") or "", reverse=True)
    return timeline


def get_statistics(db: Session) -> Dict[str, Any]:
    total_results = db.query(CorrelationResult).count()
    total_rules = db.query(CorrelationRule).count()
    active_rules = db.query(CorrelationRule).filter(CorrelationRule.is_active == True).count()

    high = db.query(CorrelationResult).filter(CorrelationResult.correlation_score >= 0.7).count()
    medium = db.query(CorrelationResult).filter(
        CorrelationResult.correlation_score >= 0.4,
        CorrelationResult.correlation_score < 0.7,
    ).count()
    low = db.query(CorrelationResult).filter(CorrelationResult.correlation_score < 0.4).count()

    type_dist = defaultdict(int)
    for r in db.query(CorrelationResult).all():
        type_dist[f"{r.source_type}->{r.target_type}"] += 1

    rule_usage = defaultdict(int)
    for r in db.query(CorrelationResult).filter(CorrelationResult.rule_id.isnot(None)).all():
        rule_usage[r.rule_id] += 1

    top_rules = []
    for rid, count in sorted(rule_usage.items(), key=lambda x: x[1], reverse=True)[:10]:
        rule = db.query(CorrelationRule).filter(CorrelationRule.id == rid).first()
        top_rules.append({
            "rule_id": rid,
            "rule_name": rule.name if rule else "Unknown",
            "usage_count": count,
        })

    return {
        "total_results": total_results,
        "total_rules": total_rules,
        "active_rules": active_rules,
        "score_distribution": {"high": high, "medium": medium, "low": low},
        "type_distribution": dict(type_dist),
        "top_rules": top_rules,
    }
