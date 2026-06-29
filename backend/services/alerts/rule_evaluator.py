"""Alert rule evaluation module"""
import uuid
import asyncio
import json
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, desc, asc

from models.models import Alert, AlertRule, Vulnerability, EventAggregation, AggregationRule, AggregationResult, alert_severities, alert_statuses, event_aggregation_types


class AlertRuleEvaluator:
    """Handles evaluation of alert rules"""
    
    def __init__(self, db: Session):
        self.db = db
        self.now = datetime.now(_BJT)
    
    def evaluate_all_rules(self):
        """Evaluate all enabled alert rules"""
        rules = self.db.query(AlertRule).filter(AlertRule.enabled == True).all()
        
        for rule in rules:
            try:
                self._evaluate_single_rule(rule)
            except Exception as e:
                # Log error but continue with other rules
                print(f"Rule evaluation failed for rule {rule.id}: {e}")
    
    def _evaluate_single_rule(self, rule: AlertRule):
        """Evaluate a single alert rule"""
        condition = rule.condition or {}
        vuln_count = 0

        if condition.get("type") == "severity_threshold":
            severity = condition.get("severity", "critical")
            vuln_count = self.db.query(func.count(Vulnerability.id)).filter(
                Vulnerability.severity == severity,
                Vulnerability.status.in_(["open", "confirmed"]),
            ).scalar() or 0
            threshold = condition.get("threshold", 10)
            if vuln_count >= threshold:
                self._create_alert(rule, f"Severity threshold exceeded: {vuln_count} {severity} vulnerabilities")
        
        elif condition.get("type") == "asset_count_threshold":
            asset_count = self.db.query(func.count(Vulnerability.asset_id)).filter(
                Vulnerability.severity.in_(["critical", "high"]),
                Vulnerability.status.in_(["open", "confirmed"]),
            ).scalar() or 0
            threshold = condition.get("threshold", 5)
            if asset_count >= threshold:
                self._create_alert(rule, f"Asset count threshold exceeded: {asset_count} assets with critical/high vulnerabilities")
        
        elif condition.get("type") == "time_window":
            time_window = condition.get("window", 24)  # hours
            severity = condition.get("severity", "critical")
            since = self.now - timedelta(hours=time_window)
            
            recent_vulns = self.db.query(func.count(Vulnerability.id)).filter(
                Vulnerability.severity == severity,
                Vulnerability.created_at >= since,
                Vulnerability.status.in_(["open", "confirmed"]),
            ).scalar() or 0
            
            threshold = condition.get("threshold", 1)
            if recent_vulns >= threshold:
                self._create_alert(rule, f"{recent_vulns} new {severity} vulnerabilities in {time_window} hours")
    
    def _create_alert(self, rule: AlertRule, message: str):
        """Create a new alert"""
        # Check if similar alert already exists and not resolved
        existing_alert = self.db.query(Alert).filter(
            Alert.rule_id == rule.id,
            Alert.status.in_(["new", "investigating", "open"]),
            Alert.message == message,
        ).first()
        
        if not existing_alert:
            alert = Alert(
                id=str(uuid.uuid4()),
                rule_id=rule.id,
                rule_name=rule.name,
                message=message,
                severity=rule.severity or "medium",
                status="new",
                created_at=self.now,
                source="rule_engine"
            )
            self.db.add(alert)
            self.db.commit()
            return alert
        return existing_alert