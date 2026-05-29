import uuid
import asyncio
import json
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, desc, asc

from models.models import (
    Alert, AlertRule, Vulnerability, EventAggregation, AggregationRule, 
    AggregationResult, alert_severities, alert_statuses, event_aggregation_types
)
from services.notification import send_notification
from services.threat_intel import ThreatIntelService


def check_alert_rules(db: Session):
    """检查所有告警规则"""
    rules = db.query(AlertRule).filter(AlertRule.enabled == True).all()
    now = datetime.now(_BJT)
    for rule in rules:
        try:
            _evaluate_rule(db, rule, now)
        except Exception as e:
            # 记录错误但继续处理其他规则
            print(f"Rule evaluation failed for rule {rule.id}: {e}")
    
    # 处理告警聚合
    process_alert_aggregation(db)
    
    # 处理告警降噪
    process_alert_noise_reduction(db)


def _evaluate_rule(db: Session, rule: AlertRule, now: datetime):
    """评估单个告警规则"""
    condition = rule.condition or {}
    vuln_count = 0

    if condition.get("type") == "severity_threshold":
        severity = condition.get("severity", "critical")
        from sqlalchemy import func
        vuln_count = db.query(func.count(Vulnerability.id)).filter(
            Vulnerability.severity == severity,
            Vulnerability.status.in_(["open", "confirmed"]),
        ).scalar() or 0
        threshold = condition.get("threshold", 10)
        if vuln_count >= threshold:
            last_alert = db.query(Alert).filter(
                Alert.rule_id == rule.id,
                Alert.triggered_at > now.replace(tzinfo=timezone.utc) - __import__("datetime").timedelta(minutes=rule.cooldown_minutes),
            ).first()
            if not last_alert:
                alert = Alert(
                    id=str(uuid.uuid4()), rule_id=rule.id,
                    title=f"{severity} vulnerability threshold breached",
                    content=f"Found {vuln_count} {severity} vulnerabilities (threshold: {threshold})",
                    severity=rule.severity,
                )
                db.add(alert)
                db.commit()
                send_notification(rule.channel, rule.channel_config, alert.title, alert.content)

    elif condition.get("type") == "sla_breach":
        from sqlalchemy import func
        breached = db.query(func.count(Vulnerability.id)).filter(
            Vulnerability.status.in_(["open", "confirmed", "fixing"]),
            Vulnerability.sla_deadline != None,
            Vulnerability.sla_deadline < now,
        ).scalar() or 0
        if breached > 0:
            last_alert = db.query(Alert).filter(
                Alert.rule_id == rule.id,
                Alert.triggered_at > now.replace(tzinfo=timezone.utc) - __import__("datetime").timedelta(minutes=rule.cooldown_minutes),
            ).first()
            if not last_alert:
                alert = Alert(
                    id=str(uuid.uuid4()), rule_id=rule.id,
                    title=f"SLA breach detected",
                    content=f"{breached} vulnerabilities have breached their SLA deadline",
                    severity=rule.severity,
                )
                db.add(alert)
                db.commit()
                send_notification(rule.channel, rule.channel_config, alert.title, alert.content)


def process_alert_aggregation(db: Session):
    """处理告警聚合"""
    aggregation_rules = db.query(AggregationRule).filter(
        AggregationRule.is_active == True
    ).all()
    
    now = datetime.now(_BJT)
    
    for rule in aggregation_rules:
        try:
            _process_aggregation_rule(db, rule, now)
        except Exception as e:
            print(f"Aggregation rule processing failed for rule {rule.id}: {e}")


def _process_aggregation_rule(db: Session, rule: AggregationRule, now: datetime):
    """处理单个聚合规则"""
    # 获取时间窗口内的活跃告警
    time_window_start = now - timedelta(seconds=rule.time_window)
    
    query = db.query(Alert).filter(
        Alert.status.in_(alert_statuses),
        Alert.triggered_at >= time_window_start,
        Alert.is_aggregated == False  # 只处理未聚合的告警
    )
    
    # 应用聚合条件
    conditions = rule.conditions or []
    for condition in conditions:
        query = _apply_aggregation_condition(query, condition)
    
    # 获取符合条件的告警
    alerts = query.order_by(desc(Alert.triggered_at)).limit(rule.max_alerts).all()
    
    if len(alerts) < 2:  # 需要至少2个告警才能聚合
        return
    
    # 创建聚合事件
    aggregation = _create_aggregation(db, rule, alerts)
    
    # 处理聚合结果
    result = _apply_aggregation_strategy(db, rule, alerts, aggregation)
    
    # 记录聚合结果
    aggregation_result = AggregationResult(
        aggregation_id=aggregation.id,
        rule_id=rule.id,
        result_data=result,
        processed_alerts=[alert.id for alert in alerts],
        merged_alerts=result.get("merged_alerts", []),
        reduction_count=result.get("reduction_count", 0),
        false_positive_count=result.get("false_positive_count", 0),
        execution_time=result.get("execution_time", 0.0),
        status="success"
    )
    db.add(aggregation_result)
    
    # 更新告警状态
    _update_alerts_after_aggregation(db, alerts, aggregation)
    
    db.commit()


def _apply_aggregation_condition(query, condition: Dict[str, Any]):
    """应用聚合条件"""
    field = condition.get("field")
    operator = condition.get("operator")
    value = condition.get("value")
    
    if field == "severity":
        if operator == "in":
            query = query.filter(Alert.severity.in_(value))
        elif operator == "not_in":
            query = query.filter(Alert.severity.notin_(value))
    
    elif field == "source":
        if operator == "in":
            query = query.filter(Alert.source.in_(value))
    
    elif field == "asset":
        if operator == "in":
            query = query.filter(Alert.affected_assets.contains(value))
    
    elif field == "rule_id":
        if operator == "in":
            query = query.filter(Alert.rule_id.in_(value))
    
    return query


def _create_aggregation(db: Session, rule: AggregationRule, alerts: List[Alert]) -> EventAggregation:
    """创建聚合事件"""
    # 计算时间范围
    start_time = min(alert.triggered_at for alert in alerts)
    end_time = max(alert.triggered_at for alert in alerts)
    
    # 收集受影响资产和规则
    affected_assets = set()
    affected_rules = set()
    affected_sources = set()
    
    for alert in alerts:
        if alert.affected_assets:
            affected_assets.update(alert.affected_assets)
        affected_rules.add(alert.rule_id)
        if alert.source:
            affected_sources.add(alert.source)
    
    # 计算严重程度分布
    severity_counts = {}
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
    
    # 计算评估信息
    severity = _calculate_aggregation_severity(severity_counts)
    confidence_score = _calculate_aggregation_confidence(alerts)
    priority_score = _calculate_aggregation_priority(alerts, rule.priority_logic)
    
    # 创建聚合事件
    aggregation = EventAggregation(
        title=f"{rule.name} - Aggregated Event",
        description=rule.description,
        aggregation_type=rule.aggregation_type,
        start_time=start_time,
        end_time=end_time,
        affected_assets=list(affected_assets),
        affected_rules=list(affected_rules),
        affected_sources=list(affected_sources),
        total_alerts=len(alerts),
        critical_count=severity_counts.get("critical", 0),
        high_count=severity_counts.get("high", 0),
        medium_count=severity_counts.get("medium", 0),
        low_count=severity_counts.get("low", 0),
        severity=severity,
        confidence_score=confidence_score,
        priority_score=priority_score,
        metadata={
            "rule_name": rule.name,
            "alerts_count": len(alerts),
            "severity_distribution": severity_counts,
            "strategy": rule.strategy
        }
    )
    
    db.add(aggregation)
    db.flush()  # 获取ID但未提交
    
    return aggregation


def _apply_aggregation_strategy(db: Session, rule: AggregationRule, alerts: List[Alert], 
                                aggregation: EventAggregation) -> Dict[str, Any]:
    """应用聚合策略"""
    strategy = rule.strategy or "merge"
    result = {"strategy": strategy, "start_time": datetime.now()}
    
    if strategy == "merge":
        merged_alerts = _merge_alerts(db, alerts, aggregation)
        result["merged_alerts"] = merged_alerts
        result["reduction_count"] = len(alerts) - len(merged_alerts)
    elif strategy == "group_by":
        result["groups"] = _group_alerts_by_criteria(alerts)
        result["reduction_count"] = len([alert for group in result["groups"] for alert in group["alerts"]])
    elif strategy == "keep_separate":
        result["merged_alerts"] = []
        result["reduction_count"] = 0
    
    # 记录执行时间
    result["execution_time"] = (datetime.now() - result["start_time"]).total_seconds()
    
    return result


def _merge_alerts(db: Session, alerts: List[Alert], aggregation: EventAggregation) -> List[str]:
    """合并告警"""
    if len(alerts) <= 1:
        return []
    
    # 选择保留的主告警（最新的严重告警）
    primary_alert = max(alerts, key=lambda a: (
        _get_severity_level(a.severity),
        a.triggered_at
    ))
    
    # 设置主告警为聚合状态
    primary_alert.is_aggregated = True
    primary_alert.aggregation_id = aggregation.id
    primary_alert.aggregated_from = [alert.id for alert in alerts if alert.id != primary_alert.id]
    primary_alert.aggregation_type = "merge"
    primary_alert.aggregation_score = _calculate_merge_score(alerts)
    
    # 标记其他告警为已聚合
    merged_alerts = []
    for alert in alerts:
        if alert.id != primary_alert.id:
            alert.status = "aggregated"
            alert.is_aggregated = True
            alert.aggregated_from = [alert.id]
            merged_alerts.append(alert.id)
    
    return merged_alerts


def _group_alerts_by_criteria(alerts: List[Alert]) -> List[Dict]:
    """按条件分组告警"""
    groups = {}
    
    for alert in alerts:
        # 按严重程度分组
        severity = alert.severity
        if severity not in groups:
            groups[severity] = {
                "severity": severity,
                "alerts": [],
                "count": 0
            }
        groups[severity]["alerts"].append(alert)
        groups[severity]["count"] += 1
    
    return list(groups.values())


def _update_alerts_after_aggregation(db: Session, alerts: List[Alert], aggregation: EventAggregation):
    """聚合后更新告警状态"""
    for alert in alerts:
        alert.aggregation_id = aggregation.id
        if alert not in aggregation.alerts:
            aggregation.alerts.append(alert)


def _calculate_aggregation_severity(severity_counts: Dict[str, int]) -> str:
    """计算聚合事件的严重程度"""
    if severity_counts.get("critical", 0) > 0:
        return "critical"
    elif severity_counts.get("high", 0) > 0:
        return "high"
    elif severity_counts.get("medium", 0) > 0:
        return "medium"
    else:
        return "low"


def _calculate_aggregation_confidence(alerts: List[Alert]) -> float:
    """计算聚合置信度"""
    if not alerts:
        return 0.0
    
    # 基于告警数量和一致性计算置信度
    total_confidence = sum(alert.severity_confidence if hasattr(alert, 'severity_confidence') else 1.0 for alert in alerts)
    consistency_score = 1.0 if len(set(alert.severity for alert in alerts)) == 1 else 0.5
    
    return min(100.0, (total_confidence / len(alerts)) * 50 + consistency_score * 50)


def _calculate_aggregation_priority(alerts: List[Alert], priority_logic: Dict[str, Any]) -> int:
    """计算聚合优先级"""
    if priority_logic:
        # 使用自定义优先级逻辑
        severity_weights = priority_logic.get("severity_weights", {
            "critical": 100,
            "high": 80,
            "medium": 60,
            "low": 40,
            "info": 20
        })
        
        total_priority = 0
        for alert in alerts:
            total_priority += severity_weights.get(alert.severity, 50)
        
        return min(100, total_priority // len(alerts))
    else:
        # 默认优先级计算
        return len(alerts) * 10


def _get_severity_level(severity: str) -> int:
    """获取严重程度级别"""
    levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return levels.get(severity, 2)


def _calculate_merge_score(alerts: List[Alert]) -> int:
    """计算合并分数"""
    if len(alerts) <= 1:
        return 0
    
    # 基于告警数量和严重程度计算合并分数
    severity_bonus = sum(_get_severity_level(alert.severity) for alert in alerts)
    time_bonus = len(alerts) * 5
    
    return min(100, severity_bonus + time_bonus)


def process_alert_noise_reduction(db: Session):
    """处理告警降噪"""
    # 这里可以实现基于机器学习的降噪算法
    # 暂时使用简单的规则进行降噪
    
    # 查找重复告警
    from sqlalchemy import func
    duplicate_alerts = db.query(
        Alert.title,
        Alert.content,
        Alert.source,
        func.count(Alert.id).label('count')
    ).filter(
        Alert.status == "active",
        Alert.is_aggregated == False
    ).group_by(
        Alert.title,
        Alert.content,
        Alert.source
    ).having(
        func.count(Alert.id) > 1
    ).all()
    
    for group in duplicate_alerts:
        if group.count > 5:  # 只有重复超过5次的才考虑降噪
            _process_duplicate_alerts(db, group.title, group.content, group.source)


def _process_duplicate_alerts(db: Session, title: str, content: str, source: str):
    """处理重复告警"""
    # 获取最近的告警
    recent_alerts = db.query(Alert).filter(
        Alert.title == title,
        Alert.content == content,
        Alert.source == source,
        Alert.status == "active"
    ).order_by(desc(Alert.triggered_at)).limit(1).all()
    
    if recent_alerts:
        # 标记其他告警为误报
        db.query(Alert).filter(
            Alert.title == title,
            Alert.content == content,
            Alert.source == source,
            Alert.status == "active",
            Alert.id != recent_alerts[0].id
        ).update({Alert.status: "false_positive"})
