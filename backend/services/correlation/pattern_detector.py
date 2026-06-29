"""Pattern detection and correlation analysis"""
import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any, Set
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, desc, asc, case

from models.models import Alert, Vulnerability, Asset, EventAggregation, CorrelationRule, CorrelationPattern
from services.correlation.scoring import EventScorer


class PatternDetector:
    """Handles detection of patterns and correlations in security events"""
    
    def __init__(self, db: Session):
        self.db = db
        self.scorer = EventScorer(db)
        self.now = datetime.now(_BJT)
    
    def detect_patterns(self) -> List[Dict[str, Any]]:
        """Detect all types of patterns in security events"""
        patterns = []
        
        # Detect attack patterns
        attack_patterns = self._detect_attack_patterns()
        patterns.extend(attack_patterns)
        
        # Detect temporal patterns
        temporal_patterns = self._detect_temporal_patterns()
        patterns.extend(temporal_patterns)
        
        # Detect asset patterns
        asset_patterns = self._detect_asset_patterns()
        patterns.extend(asset_patterns)
        
        # Detect threat patterns
        threat_patterns = self._detect_threat_patterns()
        patterns.extend(threat_patterns)
        
        return patterns
    
    def _detect_attack_patterns(self) -> List[Dict[str, Any]]:
        """Detect attack patterns"""
        patterns = []
        
        # Detect brute force attacks
        brute_force = self._detect_brute_force_patterns()
        patterns.extend(brute_force)
        
        # Detect port scanning
        port_scanning = self._detect_port_scanning_patterns()
        patterns.extend(port_scanning)
        
        # Detect DDoS attempts
        ddos_patterns = self._detect_ddos_patterns()
        patterns.extend(ddos_patterns)
        
        return patterns
    
    def _detect_brute_force_patterns(self) -> List[Dict[str, Any]]:
        """Detect brute force attack patterns"""
        patterns = []
        
        # Look for multiple failed login attempts
        time_window = self.now - timedelta(hours=1)
        
        # Group by asset and username
        failed_logins = self.db.query(
            Alert.asset_id,
            Alert.content,
            func.count(Alert.id).label('attempt_count'),
            func.min(Alert.created_at).label('first_attempt'),
            func.max(Alert.created_at).label('last_attempt')
        ).filter(
            Alert.created_at >= time_window,
            Alert.title.like('%failed%login%'),
            Alert.severity.in_(['high', 'critical'])
        ).group_by(
            Alert.asset_id, Alert.content
        ).having(
            func.count(Alert.id) >= 5  # At least 5 failed login attempts
        ).all()
        
        for group in failed_logins:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'brute_force',
                'title': f'Brute Force Attack Detected on {group.asset_id}',
                'description': f'{group.attempt_count} failed login attempts detected',
                'severity': 'high',
                'affected_assets': [group.asset_id],
                'time_range': {
                    'start': group.first_attempt,
                    'end': group.last_attempt
                },
                'evidence': {
                    'attempt_count': group.attempt_count,
                    'time_window_hours': 1,
                    'attack_type': 'brute_force'
                },
                'confidence': min(1.0, group.attempt_count / 10.0),
                'recommended_action': 'Block IP address and investigate source',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_port_scanning_patterns(self) -> List[Dict[str, Any]]:
        """Detect port scanning patterns"""
        patterns = []
        
        # Look for multiple port access attempts
        time_window = self.now - timedelta(hours=2)
        
        port_scanning = self.db.query(
            Alert.asset_id,
            func.count(func.distinct(Alert.port)).label('unique_ports'),
            func.count(Alert.id).label('attempt_count'),
            func.min(Alert.created_at).label('first_attempt'),
            func.max(Alert.created_at).label('last_attempt')
        ).filter(
            Alert.created_at >= time_window,
            Alert.title.like('%port%scan%'),
            Alert.severity.in_(['medium', 'high'])
        ).group_by(
            Alert.asset_id
        ).having(
            func.count(func.distinct(Alert.port)) >= 10  # At least 10 unique ports
        ).all()
        
        for group in port_scanning:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'port_scanning',
                'title': f'Port Scanning Detected on {group.asset_id}',
                'description': f'Access to {group.unique_ports} unique ports detected',
                'severity': 'medium',
                'affected_assets': [group.asset_id],
                'time_range': {
                    'start': group.first_attempt,
                    'end': group.last_attempt
                },
                'evidence': {
                    'unique_ports': group.unique_ports,
                    'total_attempts': group.attempt_count,
                    'time_window_hours': 2
                },
                'confidence': min(1.0, group.unique_ports / 50.0),
                'recommended_action': 'Monitor source IP and implement rate limiting',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_ddos_patterns(self) -> List[Dict[str, Any]]:
        """Detect DDoS patterns"""
        patterns = []
        
        # Look for high-volume network traffic
        time_window = self.now - timedelta(minutes=30)
        
        ddos_indicators = self.db.query(
            Alert.asset_id,
            func.count(Alert.id).label('request_count'),
            func.avg(case([(Alert.severity == 'critical', 100)], else_=50)).label('avg_severity')
        ).filter(
            Alert.created_at >= time_window,
            Alert.source == 'network_monitor'
        ).group_by(
            Alert.asset_id
        ).having(
            func.count(Alert.id) >= 100  # At least 100 requests in 30 minutes
        ).all()
        
        for indicator in ddos_indicators:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'ddos',
                'title': f'Potential DDoS Attack on {indicator.asset_id}',
                'description': f'High-volume traffic with {indicator.request_count} requests',
                'severity': 'critical',
                'affected_assets': [indicator.asset_id],
                'time_range': {
                    'start': self.now - timedelta(minutes=30),
                    'end': self.now
                },
                'evidence': {
                    'request_count': indicator.request_count,
                    'avg_severity': indicator.avg_severity,
                    'time_window_minutes': 30
                },
                'confidence': min(1.0, indicator.request_count / 500.0),
                'recommended_action': 'Enable DDoS protection and investigate source IPs',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_temporal_patterns(self) -> List[Dict[str, Any]]:
        """Detect temporal patterns"""
        patterns = []
        
        # Detect burst patterns
        burst_patterns = self._detect_burst_patterns()
        patterns.extend(burst_patterns)
        
        # Detect periodic patterns
        periodic_patterns = self._detect_periodic_patterns()
        patterns.extend(periodic_patterns)
        
        return patterns
    
    def _detect_burst_patterns(self) -> List[Dict[str, Any]]:
        """Detect burst patterns in event frequency"""
        patterns = []
        
        # Look for sudden spikes in alert volume
        time_windows = [5, 15, 60]  # minutes
        
        for window_minutes in time_windows:
            time_window = self.now - timedelta(minutes=window_minutes)
            
            alert_counts = self.db.query(
                func.date_trunc('minute', Alert.created_at),
                func.count(Alert.id).label('count')
            ).filter(
                Alert.created_at >= time_window
            ).group_by(
                func.date_trunc('minute', Alert.created_at)
            ).all()
            
            # Check for bursts (count > 3x average)
            if alert_counts:
                avg_count = sum(ac.count for ac in alert_counts) / len(alert_counts)
                burst_threshold = avg_count * 3
                
                for ac in alert_counts:
                    if ac.count > burst_threshold:
                        pattern = {
                            'pattern_id': str(uuid.uuid4()),
                            'pattern_type': 'burst',
                            'title': f'Alert Burst Detected',
                            'description': f'{ac.count} alerts in 1 minute (3x normal)',
                            'severity': 'medium',
                            'time_range': {
                                'start': ac.date_trunc,
                                'end': ac.date_trunc + timedelta(minutes=1)
                            },
                            'evidence': {
                                'alert_count': ac.count,
                                'average_count': avg_count,
                                'burst_threshold': burst_threshold,
                                'time_window_minutes': 1
                            },
                            'confidence': min(1.0, ac.count / (burst_threshold * 2)),
                            'recommended_action': 'Investigate unusual alert spike',
                            'created_at': datetime.now(_BJT)
                        }
                        patterns.append(pattern)
        
        return patterns
    
    def _detect_periodic_patterns(self) -> List[Dict[str, Any]]:
        """Detect periodic patterns"""
        patterns = []
        
        # Look for recurring alerts at regular intervals
        periodic_alerts = self.db.query(
            Alert.title,
            Alert.asset_id,
            func.count(Alert.id).label('occurrences'),
            func.min(Alert.created_at).label('first_occurrence'),
            func.max(Alert.created_at).label('last_occurrence')
        ).filter(
            Alert.created_at >= self.now - timedelta(days=7)
        ).group_by(
            Alert.title, Alert.asset_id
        ).having(
            func.count(Alert.id) >= 10  # At least 10 occurrences
        ).all()
        
        for alert in periodic_alerts:
            # Check if occurrences are periodic
            time_diff = (alert.last_occurrence - alert.first_occurrence).total_seconds()
            avg_interval = time_diff / (alert.occurrences - 1)
            
            # Simple periodicity check (variance should be low)
            intervals = []
            timestamps = sorted([alert.first_occurrence] + 
                              [alert.last_occurrence] + 
                              [self.now - timedelta(hours=i*6) for i in range(1, 6)])
            
            for i in range(1, len(timestamps)):
                intervals.append((timestamps[i] - timestamps[i-1]).total_seconds())
            
            if intervals:
                interval_variance = sum((i - avg_interval) ** 2 for i in intervals) / len(intervals)
                is_periodic = interval_variance < (avg_interval * 0.3) ** 2  # 30% variance threshold
                
                if is_periodic:
                    pattern = {
                        'pattern_id': str(uuid.uuid4()),
                        'pattern_type': 'periodic',
                        'title': f'Periodic Alert: {alert.title}',
                        'description': f'Alert occurs every {avg_interval/3600:.1f} hours',
                        'severity': 'low',
                        'affected_assets': [alert.asset_id],
                        'time_range': {
                            'start': alert.first_occurrence,
                            'end': alert.last_occurrence
                        },
                        'evidence': {
                            'occurrences': alert.occurrences,
                            'average_interval_seconds': avg_interval,
                            'interval_variance': interval_variance,
                            'is_periodic': is_periodic
                        },
                        'confidence': 0.8,
                        'recommended_action': 'Investigate scheduled process or scheduled task',
                        'created_at': datetime.now(_BJT)
                    }
                    patterns.append(pattern)
        
        return patterns
    
    def _detect_asset_patterns(self) -> List[Dict[str, Any]]:
        """Detect asset-related patterns"""
        patterns = []
        
        # Detect vulnerable assets
        vulnerable_assets = self._detect_vulnerable_assets()
        patterns.extend(vulnerable_assets)
        
        # Detect asset chaining
        asset_chaining = self._detect_asset_chaining()
        patterns.extend(asset_chaining)
        
        return patterns
    
    def _detect_vulnerable_assets(self) -> List[Dict[str, Any]]:
        """Detect highly vulnerable assets"""
        patterns = []
        
        # Find assets with multiple critical vulnerabilities
        vulnerable_assets = self.db.query(
            Asset.hostname,
            Asset.ip_address,
            func.count(Vulnerability.id).label('vulnerability_count'),
            func.sum(
                case([(Vulnerability.severity == 'critical', 4)], 
                     [(Vulnerability.severity == 'high', 3)], 
                     [(Vulnerability.severity == 'medium', 2)], 
                     else_=1)
            ).label('severity_score')
        ).join(
            Vulnerability, Asset.id == Vulnerability.asset_id
        ).filter(
            Vulnerability.status == 'open',
            Vulnerability.created_at >= self.now - timedelta(days=30)
        ).group_by(
            Asset.id, Asset.hostname, Asset.ip_address
        ).having(
            func.count(Vulnerability.id) >= 5  # At least 5 vulnerabilities
        ).all()
        
        for asset in vulnerable_assets:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'highly_vulnerable',
                'title': f'Highly Vulnerable Asset: {asset.hostname}',
                'description': f'{asset.vulnerability_count} vulnerabilities with severity score {asset.severity_score}',
                'severity': 'high' if asset.severity_score > 10 else 'medium',
                'affected_assets': [asset.ip_address],
                'time_range': {
                    'start': self.now - timedelta(days=30),
                    'end': self.now
                },
                'evidence': {
                    'vulnerability_count': asset.vulnerability_count,
                    'severity_score': asset.severity_score,
                    'time_window_days': 30
                },
                'confidence': min(1.0, asset.vulnerability_count / 20.0),
                'recommended_action': 'Prioritize remediation for critical vulnerabilities',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_asset_chaining(self) -> List[Dict[str, Any]]:
        """Detect potential asset chaining scenarios"""
        patterns = []
        
        # Look for assets that could be chained together
        # This is a simplified version - in production would use graph analysis
        
        chain_candidates = self.db.query(
            Asset.hostname,
            Asset.ip_address,
            func.count(Vulnerability.id).label('vulnerabilities')
        ).join(
            Vulnerability, Asset.id == Vulnerability.asset_id
        ).filter(
            Vulnerability.severity.in_(['critical', 'high']),
            Vulnerability.status == 'open'
        ).group_by(
            Asset.id, Asset.hostname, Asset.ip_address
        ).having(
            func.count(Vulnerability.id) >= 3  # At least 3 high-severity vulnerabilities
        ).all()
        
        if len(chain_candidates) >= 2:
            # Potential chaining detected
            hostnames = [c.hostname for c in chain_candidates[:5]]  # Top 5
            
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'asset_chaining',
                'title': 'Potential Asset Chaining Detected',
                'description': f'Multiple assets with high vulnerabilities: {", ".join(hostnames)}',
                'severity': 'high',
                'affected_assets': [c.ip_address for c in chain_candidates],
                'time_range': {
                    'start': self.now - timedelta(days=30),
                    'end': self.now
                },
                'evidence': {
                    'affected_assets_count': len(chain_candidates),
                    'high_vulnerability_assets': [c.hostname for c in chain_candidates]
                },
                'confidence': 0.7,
                'recommended_action': 'Review network segmentation and access controls',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_threat_patterns(self) -> List[Dict[str, Any]]:
        """Detect threat-related patterns"""
        patterns = []
        
        # Detect threat actor patterns
        threat_actor_patterns = self._detect_threat_actor_patterns()
        patterns.extend(threat_actor_patterns)
        
        # Detect attack campaign patterns
        campaign_patterns = self._detect_campaign_patterns()
        patterns.extend(campaign_patterns)
        
        return patterns
    
    def _detect_threat_actor_patterns(self) -> List[Dict[str, Any]]:
        """Detect potential threat actor patterns"""
        patterns = []
        
        # Look for coordinated attacks from multiple sources
        coordinated_attacks = self.db.query(
            Alert.source_ip,
            func.count(Alert.id).label('attack_count'),
            func.count(func.distinct(Alert.target)).label('target_count')
        ).filter(
            Alert.created_at >= self.now - timedelta(hours=6),
            Alert.severity.in_(['high', 'critical'])
        ).group_by(
            Alert.source_ip
        ).having(
            func.count(Alert.id) >= 10  # At least 10 attacks from single source
        ).all()
        
        for attack in coordinated_attacks:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'threat_actor',
                'title': f'Potential Threat Actor Activity from {attack.source_ip}',
                'description': f'{attack.attack_count} attacks targeting {attack.target_count} assets',
                'severity': 'critical',
                'affected_assets': list(set(Alert.target for Alert in self.db.query(Alert.target).filter(
                    Alert.source_ip == attack.source_ip,
                    Alert.created_at >= self.now - timedelta(hours=6)
                ))),
                'time_range': {
                    'start': self.now - timedelta(hours=6),
                    'end': self.now
                },
                'evidence': {
                    'source_ip': attack.source_ip,
                    'attack_count': attack.attack_count,
                    'target_count': attack.target_count,
                    'time_window_hours': 6
                },
                'confidence': min(1.0, attack.attack_count / 50.0),
                'recommended_action': 'Block source IP and investigate immediately',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns
    
    def _detect_campaign_patterns(self) -> List[Dict[str, Any]]:
        """Detect coordinated attack campaigns"""
        patterns = []
        
        # Look for related attack patterns across multiple assets
        campaign_indicators = self.db.query(
            Alert.title,
            func.count(func.distinct(Alert.asset_id)).label('affected_assets'),
            func.count(Alert.id).label('total_incidents'),
            func.min(Alert.created_at).label('first_incident'),
            func.max(Alert.created_at).label('last_incident')
        ).filter(
            Alert.created_at >= self.now - timedelta(days=3),
            Alert.severity.in_(['high', 'critical'])
        ).group_by(
            Alert.title
        ).having(
            func.count(func.distinct(Alert.asset_id)) >= 3  # Affects at least 3 assets
        ).all()
        
        for indicator in campaign_indicators:
            pattern = {
                'pattern_id': str(uuid.uuid4()),
                'pattern_type': 'campaign',
                'title': f'Attack Campaign Detected: {indicator.title}',
                'description': f'Affects {indicator.affected_assets} assets with {indicator.total_incidents} incidents',
                'severity': 'high',
                'affected_assets': list(set(Alert.asset_id for Alert in self.db.query(Alert.asset_id).filter(
                    Alert.title == indicator.title,
                    Alert.created_at >= self.now - timedelta(days=3)
                ))),
                'time_range': {
                    'start': indicator.first_incident,
                    'end': indicator.last_incident
                },
                'evidence': {
                    'affected_assets_count': indicator.affected_assets,
                    'total_incidents': indicator.total_incidents,
                    'campaign_duration_days': 3
                },
                'confidence': 0.8,
                'recommended_action': 'Review affected assets for similar vulnerabilities',
                'created_at': datetime.now(_BJT)
            }
            patterns.append(pattern)
        
        return patterns