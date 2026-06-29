"""Event scoring and correlation logic"""
import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from models.models import Alert, Vulnerability, Asset, AlertRule, VulnerabilityType
from services.correlation.severity import SeverityCalculator


class EventScorer:
    """Handles scoring of security events for correlation analysis"""
    
    def __init__(self, db: Session):
        self.db = db
        self.severity_calc = SeverityCalculator()
        self.now = datetime.now(_BJT)
    
    def score_alert(self, alert: Alert) -> Dict[str, Any]:
        """Calculate comprehensive score for an alert"""
        base_score = self._calculate_base_score(alert)
        temporal_score = self._calculate_temporal_score(alert)
        asset_score = self._calculate_asset_score(alert)
        threat_score = self._calculate_threat_score(alert)
        
        total_score = base_score + temporal_score + asset_score + threat_score
        
        return {
            'total_score': total_score,
            'base_score': base_score,
            'temporal_score': temporal_score,
            'asset_score': asset_score,
            'threat_score': threat_score,
            'severity_level': self._get_severity_level(total_score),
            'confidence': self._calculate_confidence(alert, total_score)
        }
    
    def score_vulnerability(self, vuln: Vulnerability) -> Dict[str, Any]:
        """Calculate comprehensive score for a vulnerability"""
        base_score = self._calculate_vulnerability_base_score(vuln)
        asset_score = self._calculate_vulnerability_asset_score(vuln)
        exploit_score = self._calculate_exploitability_score(vuln)
        business_score = self._calculate_business_impact_score(vuln)
        
        total_score = base_score + asset_score + exploit_score + business_score
        
        return {
            'total_score': total_score,
            'base_score': base_score,
            'asset_score': asset_score,
            'exploit_score': exploit_score,
            'business_score': business_score,
            'severity_level': self._get_severity_level(total_score),
            'confidence': self._calculate_vulnerability_confidence(vuln, total_score)
        }
    
    def calculate_correlation_score(self, events: List[Any]) -> float:
        """Calculate correlation score for multiple events"""
        if not events:
            return 0.0
        
        # Score each event
        scores = []
        for event in events:
            if hasattr(event, 'score'):
                scores.append(event.score)
            else:
                # Calculate score if not available
                if hasattr(event, 'severity'):
                    score = self.severity_calc.get_severity_weight(event.severity)
                    scores.append(score)
                else:
                    scores.append(0)
        
        # Calculate correlation based on score similarity, timing, and asset
        temporal_correlation = self._calculate_temporal_correlation(events)
        asset_correlation = self._calculate_asset_correlation(events)
        severity_correlation = self._calculate_severity_correlation(scores)
        
        # Weighted average of correlations
        correlation_score = (
            0.4 * temporal_correlation +
            0.3 * asset_correlation +
            0.3 * severity_correlation
        )
        
        return correlation_score
    
    def _calculate_base_score(self, alert: Alert) -> float:
        """Calculate base score for alert"""
        severity_weights = {'critical': 100, 'high': 80, 'medium': 60, 'low': 40, 'info': 20}
        base_score = severity_weights.get(alert.severity, 50)
        
        # Adjust for alert rule importance
        if alert.rule_id:
            rule = self.db.query(AlertRule).filter(AlertRule.id == alert.rule_id).first()
            if rule:
                if rule.priority == 'high':
                    base_score *= 1.2
                elif rule.priority == 'low':
                    base_score *= 0.8
        
        return base_score
    
    def _calculate_temporal_score(self, alert: Alert) -> float:
        """Calculate temporal score based on alert timing"""
        # Check if alert is part of a trend
        recent_alerts = self.db.query(Alert).filter(
            Alert.created_at >= self.now - timedelta(hours=1),
            Alert.severity == alert.severity,
            Alert.asset_id == alert.asset_id
        ).count()
        
        # Increase score if multiple similar alerts in short time
        if recent_alerts > 5:
            return 20.0
        elif recent_alerts > 2:
            return 10.0
        else:
            return 0.0
    
    def _calculate_asset_score(self, alert: Alert) -> float:
        """Calculate score based on asset criticality"""
        if alert.asset_id:
            asset = self.db.query(Asset).filter(Asset.id == alert.asset_id).first()
            if asset:
                criticality_weights = {'critical': 30, 'high': 20, 'medium': 10, 'low': 5}
                return criticality_weights.get(asset.criticality, 10)
        
        return 10.0
    
    def _calculate_threat_score(self, alert: Alert) -> float:
        """Calculate score based on threat intelligence"""
        # This would integrate with threat intelligence service
        # For now, return base value
        if alert.source == 'threat_intel':
            return 25.0
        elif alert.source == 'malware_detection':
            return 20.0
        else:
            return 0.0
    
    def _calculate_vulnerability_base_score(self, vuln: Vulnerability) -> float:
        """Calculate base score for vulnerability"""
        severity_weights = {'critical': 100, 'high': 80, 'medium': 60, 'low': 40}
        return severity_weights.get(vuln.severity, 50)
    
    def _calculate_vulnerability_asset_score(self, vuln: Vulnerability) -> float:
        """Calculate score based on asset criticality"""
        if vuln.asset_id:
            asset = self.db.query(Asset).filter(Asset.id == vuln.asset_id).first()
            if asset:
                criticality_weights = {'critical': 25, 'high': 20, 'medium': 15, 'low': 10}
                return criticality_weights.get(asset.criticality, 15)
        
        return 15.0
    
    def _calculate_exploitability_score(self, vuln: Vulnerability) -> float:
        """Calculate exploitability score"""
        # This would use CVSS scores or exploit databases
        if hasattr(vuln, 'cvss_score'):
            cvss = float(vuln.cvss_score)
            if cvss >= 9.0:
                return 30.0
            elif cvss >= 7.0:
                return 20.0
            elif cvss >= 4.0:
                return 10.0
            else:
                return 5.0
        return 10.0
    
    def _calculate_business_impact_score(self, vuln: Vulnerability) -> float:
        """Calculate business impact score"""
        # This would use business impact assessment
        if hasattr(vuln, 'business_impact'):
            impact = vuln.business_impact
            if impact == 'critical':
                return 25.0
            elif impact == 'high':
                return 20.0
            elif impact == 'medium':
                return 15.0
            else:
                return 10.0
        return 15.0
    
    def _get_severity_level(self, score: float) -> str:
        """Get severity level based on score"""
        if score >= 150:
            return 'critical'
        elif score >= 120:
            return 'high'
        elif score >= 90:
            return 'medium'
        elif score >= 60:
            return 'low'
        else:
            return 'info'
    
    def _calculate_confidence(self, alert: Alert, score: float) -> float:
        """Calculate confidence in the alert"""
        # Base confidence
        confidence = 0.7
        
        # Increase confidence if alert has source information
        if alert.source and alert.source != 'unknown':
            confidence += 0.1
        
        # Increase confidence if alert has detailed information
        if alert.content and len(alert.content) > 100:
            confidence += 0.1
        
        # Increase confidence if asset is identified
        if alert.asset_id:
            confidence += 0.1
        
        return min(1.0, confidence)
    
    def _calculate_vulnerability_confidence(self, vuln: Vulnerability, score: float) -> float:
        """Calculate confidence in vulnerability assessment"""
        # Base confidence
        confidence = 0.8
        
        # Increase confidence if CVSS score is available
        if hasattr(vuln, 'cvss_score') and vuln.cvss_score:
            confidence += 0.1
        
        # Increase confidence if proof of concept exists
        if hasattr(vuln, 'poc_available') and vuln.poc_available:
            confidence += 0.1
        
        return min(1.0, confidence)
    
    def _calculate_temporal_correlation(self, events: List[Any]) -> float:
        """Calculate temporal correlation between events"""
        if len(events) < 2:
            return 0.0
        
        # Check time differences between events
        timestamps = []
        for event in events:
            if hasattr(event, 'created_at'):
                timestamps.append(event.created_at)
            elif hasattr(event, 'timestamp'):
                timestamps.append(event.timestamp)
        
        if len(timestamps) < 2:
            return 0.0
        
        # Calculate average time difference
        timestamps.sort()
        time_diffs = []
        for i in range(1, len(timestamps)):
            diff = (timestamps[i] - timestamps[i-1]).total_seconds() / 3600  # hours
            time_diffs.append(diff)
        
        avg_diff = sum(time_diffs) / len(time_diffs)
        
        # Higher correlation for smaller time differences
        if avg_diff < 1:  # less than 1 hour apart
            return 0.8
        elif avg_diff < 6:  # less than 6 hours apart
            return 0.5
        elif avg_diff < 24:  # less than 24 hours apart
            return 0.2
        else:
            return 0.0
    
    def _calculate_asset_correlation(self, events: List[Any]) -> float:
        """Calculate asset correlation between events"""
        if len(events) < 2:
            return 0.0
        
        # Check if events affect same assets
        asset_ids = set()
        for event in events:
            if hasattr(event, 'asset_id'):
                asset_ids.add(event.asset_id)
            elif hasattr(event, 'affected_assets'):
                asset_ids.update(event.affected_assets)
        
        # Higher correlation for fewer assets
        if len(asset_ids) == 1:
            return 1.0
        elif len(asset_ids) <= 3:
            return 0.6
        elif len(asset_ids) <= 5:
            return 0.3
        else:
            return 0.0
    
    def _calculate_severity_correlation(self, scores: List[float]) -> float:
        """Calculate severity correlation between events"""
        if len(scores) < 2:
            return 0.0
        
        # Calculate coefficient of variation
        mean_score = sum(scores) / len(scores)
        variance = sum((score - mean_score) ** 2 for score in scores) / len(scores)
        std_dev = variance ** 0.5
        
        # Lower correlation for higher variance
        if std_dev < 10:
            return 0.8
        elif std_dev < 30:
            return 0.5
        elif std_dev < 50:
            return 0.2
        else:
            return 0.0