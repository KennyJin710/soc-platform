"""Test cases for correlation processor"""
import pytest
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from unittest.mock import Mock, patch, MagicMock
from sqlalchemy.orm import Session

from services.correlation.processor import CorrelationProcessor
from services.correlation.scoring import EventScorer
from services.correlation.severity import SeverityCalculator
from services.correlation.pattern_detector import PatternDetector
from models.models import CorrelationPattern, EventCorrelation


class TestCorrelationProcessor:
    """Test CorrelationProcessor class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.processor = CorrelationProcessor(self.db)
    
    def test_init(self):
        """Test CorrelationProcessor initialization"""
        assert self.processor.db == self.db
        assert isinstance(self.processor.scorer, EventScorer)
        assert isinstance(self.processor.severity_calc, SeverityCalculator)
        assert isinstance(self.processor.pattern_detector, PatternDetector)
        assert self.processor.now is not None
    
    @patch.object(PatternDetector, 'detect_patterns')
    @patch.object(CorrelationProcessor, '_score_correlations')
    @patch.object(CorrelationProcessor, '_build_correlation_graph')
    @patch.object(CorrelationProcessor, '_store_correlations')
    @patch.object(CorrelationProcessor, '_generate_correlation_summary')
    def test_run_correlation_success(self, mock_summary, mock_store, mock_graph, 
                                   mock_score, mock_patterns):
        """Test successful correlation run"""
        # Mock pattern detection
        mock_patterns.return_value = [
            {
                'pattern_id': 'test1',
                'pattern_type': 'brute_force',
                'title': 'Test Brute Force',
                'severity': 'high',
                'confidence': 0.8
            }
        ]
        
        # Mock other methods
        mock_score.return_value = mock_patterns.return_value
        mock_graph.return_value = {'nodes': [], 'edges': []}
        mock_store.return_value = None
        mock_summary.return_value = {'total_correlations': 1}
        
        result = self.processor.run_correlation()
        
        # Verify all methods were called
        mock_patterns.assert_called_once()
        mock_score.assert_called_once()
        mock_graph.assert_called_once()
        mock_store.assert_called_once()
        mock_summary.assert_called_once()
        
        # Verify result structure
        assert 'summary' in result
        assert 'patterns' in result
        assert 'correlations' in result
        assert 'graph_data' in result
        assert 'generated_at' in result
    
    def test_run_correlation_error(self):
        """Test correlation run with error"""
        with patch.object(PatternDetector, 'detect_patterns') as mock_patterns:
            mock_patterns.side_effect = Exception("Detection failed")
            
            with pytest.raises(Exception) as exc_info:
                self.processor.run_correlation()
            
            assert "Correlation analysis failed" in str(exc_info.value)
    
    def test_score_correlations_empty(self):
        """Test scoring with empty correlations"""
        result = self.processor._score_correlations([])
        
        assert result == []
    
    def test_score_correlations_with_data(self):
        """Test scoring with correlations"""
        patterns = [
            {
                'pattern_id': 'test1',
                'pattern_type': 'brute_force',
                'title': 'Test Brute Force',
                'severity': 'high',
                'confidence': 0.8,
                'evidence': {'attempt_count': 10}
            }
        ]
        
        result = self.processor._score_correlations(patterns)
        
        assert len(result) == 1
        assert 'correlation_score' in result[0]
        assert 'impact_score' in result[0]
        assert 'confidence_score' in result[0]
        assert 'total_score' in result[0]
        assert 'priority' in result[0]
    
    def test_calculate_pattern_score(self):
        """Test pattern score calculation"""
        pattern = {
            'pattern_type': 'brute_force',
            'severity': 'high',
            'evidence': {'attempt_count': 10, 'target_count': 3},
            'affected_assets': ['asset1', 'asset2']
        }
        
        score = self.processor._calculate_pattern_score(pattern)
        
        assert isinstance(score, float)
        assert 0 <= score <= 100
    
    def test_calculate_pattern_impact(self):
        """Test pattern impact calculation"""
        pattern = {
            'severity': 'critical',
            'recommended_action': 'Take immediate action'
        }
        
        impact = self.processor._calculate_pattern_impact(pattern)
        
        assert isinstance(impact, float)
        assert 0 <= impact <= 100
    
    def test_determine_priority(self):
        """Test priority determination"""
        # Test critical priority
        priority = self.processor._determine_priority(85, 'high')
        assert priority == 'critical'
        
        # Test high priority
        priority = self.processor._determine_priority(65, 'medium')
        assert priority == 'high'
        
        # Test medium priority
        priority = self.processor._determine_priority(45, 'low')
        assert priority == 'medium'
        
        # Test low priority
        priority = self.processor._determine_priority(25, 'info')
        assert priority == 'low'
    
    def test_build_correlation_graph(self):
        """Test correlation graph building"""
        correlations = [
            {
                'pattern_id': 'test1',
                'pattern_type': 'brute_force',
                'title': 'Test Brute Force',
                'severity': 'high',
                'priority': 'high',
                'total_score': 75,
                'affected_assets': ['asset1']
            },
            {
                'pattern_id': 'test2',
                'pattern_type': 'port_scanning',
                'title': 'Test Port Scan',
                'severity': 'medium',
                'priority': 'medium',
                'total_score': 60,
                'affected_assets': ['asset1']
            }
        ]
        
        graph = self.processor._build_correlation_graph(correlations)
        
        assert 'nodes' in graph
        assert 'edges' in graph
        assert 'metadata' in graph
        assert len(graph['nodes']) == 2
        assert len(graph['edges']) == 1  # Should have edge due to shared asset
    
    def test_store_correlations(self):
        """Test storing correlations"""
        correlations = [
            {
                'pattern_id': 'test1',
                'pattern_type': 'brute_force',
                'title': 'Test Brute Force',
                'description': 'Test description',
                'severity': 'high',
                'priority': 'high',
                'correlation_score': 75,
                'impact_score': 80,
                'confidence_score': 0.8,
                'total_score': 78,
                'affected_assets': ['asset1'],
                'evidence': {'test': 'data'},
                'recommended_action': 'Test action',
                'created_at': datetime.now(_BJT)
            }
        ]
        
        self.processor._store_correlations(correlations)
        
        # Verify database operations
        self.db.add.assert_called()
        self.db.commit.assert_called_once()
    
    def test_generate_correlation_summary_empty(self):
        """Test generating summary with no correlations"""
        result = self.processor._generate_correlation_summary([])
        
        assert result['total_correlations'] == 0
        assert result['severity_distribution'] == {}
        assert result['priority_distribution'] == {}
        assert result['pattern_type_distribution'] == {}
        assert result['top_correlations'] == []
    
    def test_generate_correlation_summary_with_data(self):
        """Test generating summary with correlations"""
        correlations = [
            {
                'pattern_id': 'test1',
                'pattern_type': 'brute_force',
                'severity': 'high',
                'priority': 'high',
                'correlation_score': 75,
                'impact_score': 80,
                'confidence_score': 0.8,
                'total_score': 78
            },
            {
                'pattern_id': 'test2',
                'pattern_type': 'port_scanning',
                'severity': 'medium',
                'priority': 'medium',
                'correlation_score': 60,
                'impact_score': 50,
                'confidence_score': 0.7,
                'total_score': 58
            }
        ]
        
        result = self.processor._generate_correlation_summary(correlations)
        
        assert result['total_correlations'] == 2
        assert result['severity_distribution']['high'] == 1
        assert result['priority_distribution']['high'] == 1
        assert result['pattern_type_distribution']['brute_force'] == 1
        assert len(result['top_correlations']) == 1
        assert result['average_correlation_score'] == 67.5
        assert result['average_impact_score'] == 65.0
        assert result['average_confidence'] == 0.75


class TestEventScorer:
    """Test EventScorer class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.scorer = EventScorer(self.db)
    
    def test_init(self):
        """Test EventScorer initialization"""
        assert self.scorer.db == self.db
        assert self.scorer.severity_calc is not None
        assert self.scorer.now is not None
    
    def test_score_alert(self):
        """Test alert scoring"""
        alert = Mock()
        alert.severity = 'high'
        alert.rule_id = 'rule1'
        alert.asset_id = 'asset1'
        alert.source = 'test_source'
        alert.content = 'Test alert content'
        
        result = self.scorer.score_alert(alert)
        
        assert 'total_score' in result
        assert 'base_score' in result
        assert 'temporal_score' in result
        assert 'asset_score' in result
        assert 'threat_score' in result
        assert 'severity_level' in result
        assert 'confidence' in result
        assert 0 <= result['confidence'] <= 1
    
    def test_score_vulnerability(self):
        """Test vulnerability scoring"""
        vuln = Mock()
        vuln.severity = 'critical'
        vuln.asset_id = 'asset1'
        vuln.cvss_score = 9.5
        vuln.business_impact = 'high'
        
        result = self.scorer.score_vulnerability(vuln)
        
        assert 'total_score' in result
        assert 'base_score' in result
        assert 'asset_score' in result
        assert 'exploit_score' in result
        assert 'business_score' in result
        assert 'severity_level' in result
        assert 'confidence' in result
    
    def test_calculate_correlation_score_empty(self):
        """Test correlation score calculation with empty events"""
        result = self.scorer.calculate_correlation_score([])
        
        assert result == 0.0
    
    def test_calculate_severity_correlation(self):
        """Test severity correlation calculation"""
        scores = [80, 85, 75, 90, 70]
        
        result = self.scorer._calculate_severity_correlation(scores)
        
        assert isinstance(result, float)
        assert 0 <= result <= 1


class TestSeverityCalculator:
    """Test SeverityCalculator class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.calc = SeverityCalculator()
    
    def test_get_severity_weight(self):
        """Test severity weight calculation"""
        test_cases = [
            ('critical', 100),
            ('high', 80),
            ('medium', 60),
            ('low', 40),
            ('info', 20),
            ('unknown', 50)  # Default
        ]
        
        for severity, expected in test_cases:
            result = self.calc.get_severity_weight(severity)
            assert result == expected
    
    def test_get_severity_from_cvss(self):
        """Test CVSS to severity mapping"""
        test_cases = [
            (9.5, 'critical'),
            (8.0, 'high'),
            (5.5, 'medium'),
            (2.0, 'low'),
            (0.0, 'low')
        ]
        
        for cvss, expected in test_cases:
            result = self.calc.get_severity_from_cvss(cvss)
            assert result == expected
    
    def test_get_severity_color(self):
        """Test severity color mapping"""
        test_cases = [
            ('critical', '#dc3545'),
            ('high', '#fd7e14'),
            ('medium', '#ffc107'),
            ('low', '#28a745'),
            ('info', '#17a2b8'),
            ('unknown', '#6c757d')  # Default
        ]
        
        for severity, expected in test_cases:
            result = self.calc.get_severity_color(severity)
            assert result == expected
    
    def test_get_severity_icon(self):
        """Test severity icon mapping"""
        test_cases = [
            ('critical', '⚠️'),
            ('high', '🔴'),
            ('medium', '🟡'),
            ('low', '🟢'),
            ('info', '🔵'),
            ('unknown', '❓')  # Default
        ]
        
        for severity, expected in test_cases:
            result = self.calc.get_severity_icon(severity)
            assert result == expected
    
    def test_get_severity_description(self):
        """Test severity description mapping"""
        test_cases = [
            ('critical', 'Critical - Immediate action required'),
            ('high', 'High - Should be addressed promptly'),
            ('medium', 'Medium - Should be addressed soon'),
            ('low', 'Low - Can be addressed later'),
            ('info', 'Info - For awareness only'),
            ('unknown', 'Unknown severity')  # Default
        ]
        
        for severity, expected in test_cases:
            result = self.calc.get_severity_description(severity)
            assert result == expected


# Legacy function tests
def test_run_correlation_backward_compatibility():
    """Test backward compatibility of run_correlation function"""
    with patch('services.correlation.processor.CorrelationProcessor') as mock_processor:
        mock_processor.return_value.run_correlation.return_value = {'test': 'result'}
        
        from services.correlation.processor import run_correlation
        
        db = Mock(spec=Session)
        result = run_correlation(db)
        
        mock_processor.assert_called_once_with(db)
        assert result == {'test': 'result'}


def test_build_graph_data_backward_compatibility():
    """Test backward compatibility of build_graph_data function"""
    from services.correlation.processor import build_graph_data
    
    correlations = [
        {'pattern_id': 'test1', 'title': 'Test 1'},
        {'pattern_id': 'test2', 'title': 'Test 2'}
    ]
    
    result = build_graph_data(correlations)
    
    assert 'nodes' in result
    assert 'edges' in result
    assert len(result['nodes']) == 2