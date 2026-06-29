"""Alert noise reduction and duplicate detection"""
import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Set, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, func, desc

from models.models import Alert


class AlertNoiseReducer:
    """Handles noise reduction and duplicate detection for alerts"""
    
    def __init__(self, db: Session):
        self.db = db
        self.now = datetime.now(_BJT)
    
    def process_noise_reduction(self):
        """Process noise reduction for all alerts"""
        try:
            # Process duplicate alerts
            self._process_duplicate_alerts()
            
            # Process similar alerts
            self._process_similar_alerts()
            
            # Process redundant alerts
            self._process_redundant_alerts()
            
            return True
            
        except Exception as e:
            # Log error but don't fail processing
            print(f"Error in noise reduction: {e}")
            return False
    
    def _process_duplicate_alerts(self):
        """Process duplicate alerts based on exact matches"""
        similar_groups = self._group_exact_duplicates()
        
        for group in similar_groups:
            if len(group) > 1:
                # Keep the most recent alert, mark others as duplicates
                self._handle_duplicate_group(group)
    
    def _process_similar_alerts(self):
        """Process similar alerts based on content similarity"""
        similar_groups = self._group_similar_alerts()
        
        for group in similar_groups:
            if len(group) > 1:
                # Handle similar alerts
                self._handle_similar_group(group)
    
    def _process_redundant_alerts(self):
        """Process redundant alerts that provide no additional value"""
        redundant_alerts = self._find_redundant_alerts()
        
        for alert in redundant_alerts:
            # Mark as redundant instead of deleting
            alert.status = "redundant"
            alert.content = f"REDUNDANT: {alert.content}"
        
        self.db.commit()
    
    def _group_exact_duplicates(self) -> List[List[Alert]]:
        """Group alerts that are exact duplicates"""
        groups = []
        processed_alerts = set()
        
        # Query for recent alerts
        all_alerts = self.db.query(Alert).filter(
            Alert.status.in_(["new", "investigating"]),
            Alert.triggered_at >= self.now - timedelta(hours=24)
        ).all()
        
        for alert in all_alerts:
            if alert.id in processed_alerts:
                continue
                
            # Find exact duplicates
            duplicates = []
            for other in all_alerts:
                if (other.id != alert.id and 
                    other.rule_id == alert.rule_id and
                    other.title == alert.title and
                    other.content == alert.content and
                    other.asset_id == alert.asset_id):
                    duplicates.append(other)
                    processed_alerts.add(other.id)
            
            if duplicates:
                duplicates.insert(0, alert)  # Include original
                groups.append(duplicates)
                processed_alerts.add(alert.id)
        
        return groups
    
    def _group_similar_alerts(self) -> List[List[Alert]]:
        """Group alerts by similarity"""
        groups = []
        processed_alerts = set()
        
        # Query for recent alerts
        all_alerts = self.db.query(Alert).filter(
            Alert.status.in_(["new", "investigating"]),
            Alert.triggered_at >= self.now - timedelta(hours=24)
        ).all()
        
        for alert in all_alerts:
            if alert.id in processed_alerts:
                continue
                
            # Find similar alerts
            similar = []
            for other in all_alerts:
                if (other.id != alert.id and 
                    other.id not in processed_alerts and
                    self._are_similar(alert, other)):
                    similar.append(other)
                    processed_alerts.add(other.id)
            
            if similar:
                similar.insert(0, alert)  # Include original
                groups.append(similar)
                processed_alerts.add(alert.id)
        
        return groups
    
    def _find_redundant_alerts(self) -> List[Alert]:
        """Find alerts that are redundant or provide no additional value"""
        redundant = []
        
        # Query for alerts that can be considered redundant
        alerts = self.db.query(Alert).filter(
            Alert.status.in_(["new", "investigating"]),
            Alert.severity.in_(["low", "info"]),
            Alert.triggered_at < self.now - timedelta(hours=48)
        ).all()
        
        for alert in alerts:
            # Check if there are newer, similar alerts for the same asset
            newer_alerts = self.db.query(Alert).filter(
                Alert.asset_id == alert.asset_id,
                Alert.severity.in_(["low", "info"]),
                Alert.triggered_at > alert.triggered_at,
                Alert.triggered_at < self.now - timedelta(hours=24)
            ).count()
            
            if newer_alerts > 0:
                redundant.append(alert)
        
        return redundant
    
    def _handle_duplicate_group(self, group: List[Alert]):
        """Handle a group of duplicate alerts"""
        if len(group) <= 1:
            return
        
        # Sort by triggered time (newest first)
        sorted_group = sorted(group, key=lambda x: x.triggered_at, reverse=True)
        
        # Keep the newest alert, mark others as duplicates
        primary_alert = sorted_group[0]
        
        for i, alert in enumerate(sorted_group[1:], 1):
            # Mark as duplicate
            alert.status = "duplicate"
            alert.content = f"DUPLICATE OF {primary_alert.id}: {alert.content}"
            
            # Add reference to primary alert
            alert.related_alerts = alert.related_alerts or []
            if primary_alert.id not in alert.related_alerts:
                alert.related_alerts.append(primary_alert.id)
        
        # Update primary alert aggregation info
        primary_alert.aggregated_from = primary_alert.aggregated_from or []
        primary_alert.aggregated_from.extend([a.id for a in sorted_group[1:]])
        primary_alert.is_aggregated = True
        
        self.db.commit()
    
    def _handle_similar_group(self, group: List[Alert]):
        """Handle a group of similar alerts"""
        if len(group) <= 1:
            return
        
        # Sort by severity and time
        def sort_key(alert):
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            severity_score = severity_order.get(alert.severity, 0)
            return (severity_score, alert.triggered_at)
        
        sorted_group = sorted(group, key=sort_key, reverse=True)
        
        # Use highest severity as primary
        primary_alert = sorted_group[0]
        
        # Mark others as similar
        for alert in sorted_group[1:]:
            alert.status = "similar"
            alert.content = f"SIMILAR TO {primary_alert.id}: {alert.content}"
            
            # Add reference
            alert.related_alerts = alert.related_alerts or []
            if primary_alert.id not in alert.related_alerts:
                alert.related_alerts.append(primary_alert.id)
        
        # Update primary alert
        primary_alert.aggregated_from = primary_alert.aggregated_from or []
        primary_alert.aggregated_from.extend([a.id for a in sorted_group[1:]])
        primary_alert.is_aggregated = True
        
        self.db.commit()
    
    def _are_similar(self, alert1: Alert, alert2: Alert) -> bool:
        """Check if two alerts are similar"""
        # Check if from same rule
        if alert1.rule_id == alert2.rule_id:
            return True
        
        # Check if messages are similar
        if self._messages_similar(alert1.content, alert2.content):
            return True
        
        # Check if targeting same asset with similar severity
        if alert1.asset_id == alert2.asset_id:
            severity1 = self._get_severity_level(alert1.severity)
            severity2 = self._get_severity_level(alert2.severity)
            
            # Similar severity levels
            if abs(severity1 - severity2) <= 1:
                return True
        
        return False
    
    def _messages_similar(self, msg1: str, msg2: str) -> bool:
        """Check if two messages are similar"""
        if not msg1 or not msg2:
            return False
        
        # Simple keyword-based similarity
        # Convert to lowercase and remove punctuation
        words1 = set(word.lower() for word in msg1.split() if len(word) > 3)
        words2 = set(word.lower() for word in msg2.split() if len(word) > 3)
        
        # Calculate similarity
        if not words1 or not words2:
            return False
        
        intersection = words1.intersection(words2)
        union = words1.union(words2)
        
        if not union:
            return True
        
        similarity = len(intersection) / len(union)
        
        # Consider similar if they share important keywords
        return similarity >= 0.3 or len(intersection) >= 2
    
    def _get_severity_level(self, severity: str) -> int:
        """Get numeric severity level"""
        severity_levels = {
            "critical": 4,
            "high": 3,
            "medium": 2,
            "low": 1,
            "info": 0
        }
        return severity_levels.get(severity.lower(), 0)
    
    def get_noise_reduction_stats(self) -> Dict[str, Any]:
        """Get statistics about noise reduction"""
        stats = {
            "total_alerts": self.db.query(Alert).count(),
            "duplicate_alerts": self.db.query(Alert).filter(Alert.status == "duplicate").count(),
            "similar_alerts": self.db.query(Alert).filter(Alert.status == "similar").count(),
            "redundant_alerts": self.db.query(Alert).filter(Alert.status == "redundant").count(),
            "active_alerts": self.db.query(Alert).filter(Alert.status.in_(["new", "investigating"])).count(),
            "aggregated_alerts": self.db.query(Alert).filter(Alert.is_aggregated == True).count()
        }
        
        # Calculate reduction rate
        if stats["total_alerts"] > 0:
            stats["noise_reduction_rate"] = (
                (stats["duplicate_alerts"] + stats["similar_alerts"] + stats["redundant_alerts"]) 
                / stats["total_alerts"]
            ) * 100
        else:
            stats["noise_reduction_rate"] = 0
        
        return stats