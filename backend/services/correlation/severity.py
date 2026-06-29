"""Severity calculation and weighting"""
from typing import Dict, List, Optional, Any


class SeverityCalculator:
    """Handles severity calculation and weighting for security events"""
    
    def __init__(self):
        self.severity_weights = {
            'critical': 100,
            'high': 80,
            'medium': 60,
            'low': 40,
            'info': 20
        }
        
        self.cvss_severity_mapping = {
            (9.0, 10.0): 'critical',
            (7.0, 9.0): 'high',
            (4.0, 7.0): 'medium',
            (0.0, 4.0): 'low'
        }
    
    def get_severity_weight(self, severity: str) -> float:
        """Get numerical weight for severity level"""
        return self.severity_weights.get(severity.lower(), 50)
    
    def get_severity_from_cvss(self, cvss_score: float) -> str:
        """Get severity level from CVSS score"""
        for (min_score, max_score), severity in self.cvss_severity_mapping.items():
            if min_score <= cvss_score < max_score:
                return severity
        return 'low'
    
    def calculate_weighted_score(self, events: List[Dict]) -> float:
        """Calculate weighted score for multiple events"""
        if not events:
            return 0.0
        
        total_score = 0.0
        for event in events:
            severity = event.get('severity', 'medium')
            weight = self.get_severity_weight(severity)
            
            # Adjust for event timestamp (recent events weigh more)
            timestamp = event.get('timestamp')
            if timestamp:
                # This would use time-based weighting
                # For now, just use the base weight
                pass
            
            total_score += weight
        
        return total_score / len(events)
    
    def get_severity_color(self, severity: str) -> str:
        """Get color code for severity level"""
        color_map = {
            'critical': '#dc3545',  # red
            'high': '#fd7e14',     # orange
            'medium': '#ffc107',   # yellow
            'low': '#28a745',      # green
            'info': '#17a2b8'      # blue
        }
        return color_map.get(severity.lower(), '#6c757d')  # gray for unknown
    
    def get_severity_icon(self, severity: str) -> str:
        """Get icon for severity level"""
        icon_map = {
            'critical': '⚠️',
            'high': '🔴',
            'medium': '🟡',
            'low': '🟢',
            'info': '🔵'
        }
        return icon_map.get(severity.lower(), '❓')
    
    def get_severity_description(self, severity: str) -> str:
        """Get description for severity level"""
        description_map = {
            'critical': 'Critical - Immediate action required',
            'high': 'High - Should be addressed promptly',
            'medium': 'Medium - Should be addressed soon',
            'low': 'Low - Can be addressed later',
            'info': 'Info - For awareness only'
        }
        return description_map.get(severity.lower(), 'Unknown severity')