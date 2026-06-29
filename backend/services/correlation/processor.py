"""Main correlation processor - Refactored from correlation_engine.py"""
import uuid
import json
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import desc

from models.models import CorrelationPattern, EventCorrelation
from services.correlation.scoring import EventScorer
from services.correlation.severity import SeverityCalculator
from services.correlation.pattern_detector import PatternDetector


class CorrelationProcessor:
    """Main correlation processing orchestrator"""
    
    def __init__(self, db: Session):
        self.db = db
        self.scorer = EventScorer(db)
        self.severity_calc = SeverityCalculator()
        self.pattern_detector = PatternDetector(db)
        self.now = datetime.now(_BJT)
    
    def run_correlation(self) -> Dict[str, Any]:
        """Run complete correlation analysis"""
        try:
            # Step 1: Detect patterns
            patterns = self.pattern_detector.detect_patterns()
            
            # Step 2: Score correlations
            scored_correlations = self._score_correlations(patterns)
            
            # Step 3: Build correlation graph
            graph_data = self._build_correlation_graph(scored_correlations)
            
            # Step 4: Store correlations
            self._store_correlations(scored_correlations)
            
            # Step 5: Generate summary
            summary = self._generate_correlation_summary(scored_correlations)
            
            return {
                'summary': summary,
                'patterns': patterns,
                'correlations': scored_correlations,
                'graph_data': graph_data,
                'generated_at': self.now.strftime('%Y-%m-%d %H:%M:%S')
            }
            
        except Exception as e:
            raise Exception(f"Correlation analysis failed: {e}")
    
    def _score_correlations(self, patterns: List[Dict]) -> List[Dict]:
        """Score detected correlations"""
        scored = []
        
        for pattern in patterns:
            # Calculate correlation score
            correlation_score = self._calculate_pattern_score(pattern)
            
            # Calculate impact score
            impact_score = self._calculate_pattern_impact(pattern)
            
            # Calculate confidence score
            confidence_score = pattern.get('confidence', 0.5)
            
            # Combine scores
            total_score = (
                0.4 * correlation_score +
                0.4 * impact_score +
                0.2 * confidence_score
            )
            
            # Determine priority
            priority = self._determine_priority(total_score, pattern['severity'])
            
            scored_pattern = {
                **pattern,
                'correlation_score': correlation_score,
                'impact_score': impact_score,
                'confidence_score': confidence_score,
                'total_score': total_score,
                'priority': priority,
                'processed_at': self.now
            }
            
            scored.append(scored_pattern)
        
        return scored
    
    def _calculate_pattern_score(self, pattern: Dict) -> float:
        """Calculate pattern correlation score"""
        score = 0.0
        
        # Base score from pattern type
        type_scores = {
            'brute_force': 70,
            'port_scanning': 60,
            'ddos': 90,
            'burst': 50,
            'periodic': 30,
            'highly_vulnerable': 80,
            'asset_chaining': 85,
            'threat_actor': 95,
            'campaign': 75
        }
        
        score += type_scores.get(pattern['pattern_type'], 40)
        
        # Adjust for evidence strength
        evidence = pattern.get('evidence', {})
        if evidence:
            # More evidence increases score
            evidence_strength = len(evidence)
            score += min(20, evidence_strength * 2)
        
        # Adjust for affected asset count
        affected_assets = pattern.get('affected_assets', [])
        if len(affected_assets) > 1:
            score += min(15, len(affected_assets) * 3)
        
        return min(100, score)
    
    def _calculate_pattern_impact(self, pattern: Dict) -> float:
        """Calculate pattern impact score"""
        impact = 0.0
        
        # Base impact from severity
        severity_impacts = {
            'critical': 90,
            'high': 70,
            'medium': 50,
            'low': 30,
            'info': 10
        }
        
        impact += severity_impacts.get(pattern['severity'], 50)
        
        # Adjust for recommended action urgency
        action = pattern.get('recommended_action', '')
        if 'immediately' in action.lower():
            impact += 20
        elif 'promptly' in action.lower():
            impact += 15
        elif 'soon' in action.lower():
            impact += 10
        
        return min(100, impact)
    
    def _determine_priority(self, total_score: float, severity: str) -> str:
        """Determine priority level"""
        if total_score >= 80 or severity == 'critical':
            return 'critical'
        elif total_score >= 60 or severity == 'high':
            return 'high'
        elif total_score >= 40 or severity == 'medium':
            return 'medium'
        else:
            return 'low'
    
    def _build_correlation_graph(self, correlations: List[Dict]) -> Dict[str, Any]:
        """Build correlation graph data"""
        nodes = []
        edges = []
        
        # Create nodes for each correlation
        for i, corr in enumerate(correlations):
            node = {
                'id': corr['pattern_id'],
                'label': corr['title'],
                'type': 'correlation',
                'severity': corr['severity'],
                'priority': corr['priority'],
                'score': corr['total_score']
            }
            nodes.append(node)
        
        # Create edges based on shared assets
        for i, corr1 in enumerate(correlations):
            for j, corr2 in enumerate(correlations[i+1:], i+1):
                # Check if correlations share affected assets
                assets1 = set(corr1.get('affected_assets', []))
                assets2 = set(corr2.get('affected_assets', []))
                
                if assets1.intersection(assets2):
                    edge = {
                        'source': corr1['pattern_id'],
                        'target': corr2['pattern_id'],
                        'weight': len(assets1.intersection(assets2)),
                        'type': 'asset_overlap'
                    }
                    edges.append(edge)
        
        return {
            'nodes': nodes,
            'edges': edges,
            'metadata': {
                'total_nodes': len(nodes),
                'total_edges': len(edges),
                'correlation_density': len(edges) / max(1, len(nodes) * (len(nodes) - 1) / 2)
            }
        }
    
    def _store_correlations(self, correlations: List[Dict]):
        """Store correlations in database"""
        for corr in correlations:
            # Store correlation pattern
            pattern_record = CorrelationPattern(
                id=corr['pattern_id'],
                pattern_type=corr['pattern_type'],
                title=corr['title'],
                description=corr['description'],
                severity=corr['severity'],
                priority=corr['priority'],
                correlation_score=corr['correlation_score'],
                impact_score=corr['impact_score'],
                confidence_score=corr['confidence_score'],
                total_score=corr['total_score'],
                affected_assets=json.dumps(corr.get('affected_assets', [])),
                evidence_data=json.dumps(corr.get('evidence', {})),
                recommended_action=corr.get('recommended_action', ''),
                created_at=corr.get('created_at', self.now)
            )
            
            self.db.add(pattern_record)
            
            # Store event correlation (simplified - would need more detailed relationships)
            event_corr = EventCorrelation(
                id=str(uuid.uuid4()),
                pattern_id=corr['pattern_id'],
                correlation_type='detected_pattern',
                correlation_strength=corr['total_score'],
                confidence=corr['confidence_score'],
                created_at=self.now
            )
            
            self.db.add(event_corr)
        
        self.db.commit()
    
    def _generate_correlation_summary(self, correlations: List[Dict]) -> Dict[str, Any]:
        """Generate correlation analysis summary"""
        if not correlations:
            return {
                'total_correlations': 0,
                'severity_distribution': {},
                'priority_distribution': {},
                'pattern_type_distribution': {},
                'top_correlations': []
            }
        
        # Count by severity
        severity_counts = {}
        for corr in correlations:
            severity = corr['severity']
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Count by priority
        priority_counts = {}
        for corr in correlations:
            priority = corr['priority']
            priority_counts[priority] = priority_counts.get(priority, 0) + 1
        
        # Count by pattern type
        type_counts = {}
        for corr in correlations:
            pattern_type = corr['pattern_type']
            type_counts[pattern_type] = type_counts.get(pattern_type, 0) + 1
        
        # Get top correlations by score
        top_correlations = sorted(
            correlations,
            key=lambda x: x['total_score'],
            reverse=True
        )[:5]
        
        # Calculate average scores
        avg_correlation_score = sum(c['correlation_score'] for c in correlations) / len(correlations)
        avg_impact_score = sum(c['impact_score'] for c in correlations) / len(correlations)
        avg_confidence = sum(c['confidence_score'] for c in correlations) / len(correlations)
        
        return {
            'total_correlations': len(correlations),
            'severity_distribution': severity_counts,
            'priority_distribution': priority_counts,
            'pattern_type_distribution': type_counts,
            'average_correlation_score': avg_correlation_score,
            'average_impact_score': avg_impact_score,
            'average_confidence': avg_confidence,
            'top_correlations': top_correlations,
            'analysis_period': {
                'start': (self.now - timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S'),
                'end': self.now.strftime('%Y-%m-%d %H:%M:%S')
            }
        }
    
    def get_correlation_history(self, hours: int = 24) -> List[Dict]:
        """Get correlation history for specified time period"""
        from datetime import timedelta
        
        start_time = self.now - timedelta(hours=hours)
        
        correlations = self.db.query(CorrelationPattern).filter(
            CorrelationPattern.created_at >= start_time
        ).order_by(desc(CorrelationPattern.created_at)).all()
        
        history = []
        for corr in correlations:
            history.append({
                'pattern_id': corr.id,
                'pattern_type': corr.pattern_type,
                'title': corr.title,
                'severity': corr.severity,
                'priority': corr.priority,
                'total_score': corr.total_score,
                'created_at': corr.created_at.strftime('%Y-%m-%d %H:%M:%S')
            })
        
        return history
    
    def get_active_threats(self) -> List[Dict]:
        """Get currently active threats"""
        # Get correlations with high priority
        active_threats = self.db.query(CorrelationPattern).filter(
            CorrelationPattern.priority.in_(['critical', 'high']),
            CorrelationPattern.created_at >= self.now - timedelta(hours=12)
        ).order_by(desc(CorrelationPattern.total_score)).limit(10).all()
        
        threats = []
        for threat in active_threats:
            threats.append({
                'pattern_id': threat.id,
                'pattern_type': threat.pattern_type,
                'title': threat.title,
                'severity': threat.severity,
                'priority': threat.priority,
                'total_score': threat.total_score,
                'recommended_action': threat.recommended_action,
                'created_at': threat.created_at.strftime('%Y-%m-%d %H:%M:%S')
            })
        
        return threats


# Legacy compatibility functions
def _severity_weight(severity: str) -> float:
    """Get severity weight - Legacy function"""
    calc = SeverityCalculator()
    return calc.get_severity_weight(severity)


def _compute_temporal_score(events: List[Any]) -> float:
    """Compute temporal score - Legacy function"""
    # This would be implemented in the scoring module
    return 0.0


def _match_condition(event: Dict, condition: Dict) -> bool:
    """Match condition - Legacy function"""
    # Simple condition matching
    field = condition.get('field')
    operator = condition.get('operator')
    value = condition.get('value')
    
    if field and field in event:
        event_value = event[field]
        
        if operator == 'equals':
            return event_value == value
        elif operator == 'contains':
            return value in str(event_value)
        elif operator == 'greater_than':
            return float(event_value) > float(value)
        elif operator == 'less_than':
            return float(event_value) < float(value)
    
    return False


def _correlate_asset_vuln(db: Session, asset_id: str) -> List[Dict]:
    """Correlate asset vulnerabilities - Legacy function"""
    processor = CorrelationProcessor(db)
    # This would be implemented to return specific correlations
    return []


def _correlate_asset_alert(db: Session, asset_id: str) -> List[Dict]:
    """Correlate asset alerts - Legacy function"""
    processor = CorrelationProcessor(db)
    # This would be implemented to return specific correlations
    return []


def _correlate_vuln_alert(db: Session, vuln_id: str) -> List[Dict]:
    """Correlate vulnerability alerts - Legacy function"""
    processor = CorrelationProcessor(db)
    # This would be implemented to return specific correlations
    return []


def _analyze_temporal(events: List[Any]) -> Dict:
    """Analyze temporal patterns - Legacy function"""
    processor = CorrelationProcessor(events[0].db if events else None)
    # This would be implemented to return temporal analysis
    return {}


def _deduplicate_results(results: List[Dict]) -> List[Dict]:
    """Deduplicate results - Legacy function"""
    # Simple deduplication
    seen = set()
    unique = []
    
    for result in results:
        key = (result.get('pattern_type'), result.get('title'))
        if key not in seen:
            seen.add(key)
            unique.append(result)
    
    return unique


def run_correlation(db: Session) -> Dict:
    """Run correlation - Legacy function"""
    processor = CorrelationProcessor(db)
    return processor.run_correlation()


def build_graph_data(correlations: List[Dict]) -> Dict:
    """Build graph data - Legacy function"""
    processor = CorrelationProcessor(None)  # No DB needed for this
    return processor._build_correlation_graph(correlations)