"""Alert aggregation module"""
import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, desc, asc

from models.models import Alert, AlertRule, Vulnerability, EventAggregation, AggregationRule, AggregationResult, alert_severities, alert_statuses, event_aggregation_types


class AlertAggregator:
    """Handles alert aggregation and noise reduction"""
    
    def __init__(self, db: Session):
        self.db = db
        self.now = datetime.now(_BJT)
    
    def process_aggregation(self):
        """Process alert aggregation rules"""
        aggregation_rules = self.db.query(AggregationRule).filter(AggregationRule.enabled == True).all()
        
        for rule in aggregation_rules:
            try:
                self._process_single_aggregation_rule(rule)
            except Exception as e:
                print(f"Aggregation rule processing failed for rule {rule.id}: {e}")
    
    def _process_single_aggregation_rule(self, rule: AggregationRule):
        """Process a single aggregation rule"""
        # Get alerts that match the aggregation criteria
        matching_alerts = self._get_matching_alerts(rule)
        
        if len(matching_alerts) < rule.min_alerts:
            return
        
        # Create aggregation result
        aggregation = self._create_aggregation(rule, matching_alerts)
        
        # Apply aggregation strategy
        self._apply_aggregation_strategy(rule, aggregation, matching_alerts)
    
    def _get_matching_alerts(self, rule: AggregationRule) -> List[Alert]:
        """Get alerts that match aggregation criteria"""
        query = self.db.query(Alert).filter(Alert.status.in_(["new", "investigating"]))
        
        # Apply time window filter
        if rule.time_window:
            since = self.now - timedelta(minutes=rule.time_window)
            query = query.filter(Alert.created_at >= since)
        
        # Apply severity filter
        if rule.severity_filter:
            query = query.filter(Alert.severity.in_(rule.severity_filter))
        
        # Apply custom conditions
        if rule.conditions:
            # This is a simplified version - in practice you'd need more complex logic
            pass
        
        return query.all()
    
    def _create_aggregation(self, rule: AggregationRule, alerts: List[Alert]) -> AggregationResult:
        """Create an aggregation result"""
        # Calculate aggregation metrics
        severity = self._calculate_aggregation_severity(alerts)
        confidence = self._calculate_aggregation_confidence(alerts)
        priority = self._calculate_aggregation_priority(alerts)
        
        aggregation = AggregationResult(
            id=str(uuid.uuid4()),
            rule_id=rule.id,
            severity=severity,
            confidence=confidence,
            priority=priority,
            alert_count=len(alerts),
            time_window_start=min(alert.created_at for alert in alerts),
            time_window_end=max(alert.created_at for alert in alerts),
            created_at=self.now
        )
        
        self.db.add(aggregation)
        self.db.commit()
        return aggregation
    
    def _apply_aggregation_strategy(self, rule: AggregationRule, aggregation: AggregationResult, alerts: List[Alert]):
        """Apply the aggregation strategy to the alerts"""
        strategy = rule.strategy or "merge"
        
        if strategy == "merge":
            self._merge_alerts(aggregation, alerts)
        elif strategy == "group":
            self._group_alerts(aggregation, alerts)
        elif strategy == "suppress":
            self._suppress_alerts(aggregation, alerts)
    
    def _merge_alerts(self, aggregation: AggregationResult, alerts: List[Alert]):
        """Merge alerts into a single aggregated alert"""
        # Create a new aggregated alert
        merged_alert = Alert(
            id=str(uuid.uuid4()),
            rule_id=aggregation.rule_id,
            rule_name=f"Aggregated: {alerts[0].rule_name}",
            message=f"Aggregated {len(alerts)} alerts",
            severity=aggregation.severity,
            status="aggregated",
            created_at=aggregation.time_window_start,
            source="aggregation_engine",
            aggregation_id=aggregation.id
        )
        
        self.db.add(merged_alert)
        self.db.commit()
        
        # Mark original alerts as aggregated
        for alert in alerts:
            alert.status = "aggregated"
            alert.aggregation_id = aggregation.id
        
        self.db.commit()
    
    def _group_alerts(self, aggregation: AggregationResult, alerts: List[Alert]):
        """Group alerts by criteria"""
        # Group alerts by severity, source, or other criteria
        groups = {}
        for alert in alerts:
            key = f"{alert.severity}_{alert.source}"
            if key not in groups:
                groups[key] = []
            groups[key].append(alert)
        
        # Create grouped alerts
        for group_key, group_alerts in groups.items():
            grouped_alert = Alert(
                id=str(uuid.uuid4()),
                rule_id=aggregation.rule_id,
                rule_name=f"Grouped: {group_key}",
                message=f"Grouped {len(group_alerts)} alerts",
                severity=max(alert.severity for alert in group_alerts),
                status="grouped",
                created_at=aggregation.time_window_start,
                source="aggregation_engine",
                aggregation_id=aggregation.id
            )
            
            self.db.add(grouped_alert)
        
        self.db.commit()
        
        # Mark original alerts as grouped
        for alert in alerts:
            alert.status = "grouped"
            alert.aggregation_id = aggregation.id
        
        self.db.commit()
    
    def _suppress_alerts(self, aggregation: AggregationResult, alerts: List[Alert]):
        """Suppress (silence) alerts"""
        for alert in alerts:
            alert.status = "suppressed"
            alert.aggregation_id = aggregation.id
        
        self.db.commit()
    
    def _calculate_aggregation_severity(self, alerts: List[Alert]) -> str:
        """Calculate aggregated severity"""
        severity_scores = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        
        total_score = sum(severity_scores.get(alert.severity, 0) for alert in alerts)
        avg_score = total_score / len(alerts)
        
        if avg_score >= 3.5:
            return "critical"
        elif avg_score >= 2.5:
            return "high"
        elif avg_score >= 1.5:
            return "medium"
        else:
            return "low"
    
    def _calculate_aggregation_confidence(self, alerts: List[Alert]) -> float:
        """Calculate aggregation confidence score"""
        # Simple confidence based on alert count and consistency
        if len(alerts) < 2:
            return 0.5
        
        # Check consistency of severities
        severities = [alert.severity for alert in alerts]
        consistency = len(set(severities)) / len(severities)
        
        # Base confidence + consistency bonus
        return min(0.9, 0.6 + (consistency * 0.3))
    
    def _calculate_aggregation_priority(self, alerts: List[Alert]) -> int:
        """Calculate aggregation priority"""
        severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        max_severity = max(severity_map.get(alert.severity, 0) for alert in alerts)
        alert_count_factor = min(3, len(alerts) // 3)
        
        return max_severity + alert_count_factor