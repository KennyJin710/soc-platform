"""Test cases for alerts processor"""
import pytest
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from unittest.mock import Mock, patch, MagicMock
from sqlalchemy.orm import Session

from services.alerts.processor import AlertProcessor
from services.alerts.rule_evaluator import AlertRuleEvaluator
from services.alerts.aggregation import AlertAggregator
from services.alerts.noise_reduction import AlertNoiseReducer
from models.models import Alert, AlertRule, Vulnerability


class TestAlertProcessor:
    """Test AlertProcessor class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.processor = AlertProcessor(self.db)
    
    def test_init(self):
        """Test AlertProcessor initialization"""
        assert self.processor.db == self.db
        assert isinstance(self.processor.rule_evaluator, AlertRuleEvaluator)
        assert isinstance(self.processor.aggregator, AlertAggregator)
        assert isinstance(self.processor.noise_reducer, AlertNoiseReducer)
    
    @patch.object(AlertRuleEvaluator, 'evaluate_all_rules')
    @patch.object(AlertAggregator, 'process_aggregation')
    @patch.object(AlertNoiseReducer, 'process_noise_reduction')
    def test_process_alerts_success(self, mock_noise, mock_agg, mock_rule):
        """Test successful alert processing"""
        # Mock the evaluator methods
        mock_rule.return_value = None
        mock_agg.return_value = None
        mock_noise.return_value = None
        
        result = self.processor.process_alerts()
        
        # Verify all methods were called
        mock_rule.assert_called_once()
        mock_agg.assert_called_once()
        mock_noise.assert_called_once()
        
        # Should return None (no errors)
        assert result is None
    
    @patch.object(AlertRuleEvaluator, 'evaluate_all_rules')
    def test_process_alerts_evaluator_error(self, mock_rule):
        """Test alert processing fails when evaluator raises error"""
        mock_rule.side_effect = Exception("Rule evaluation failed")
        
        with pytest.raises(Exception) as exc_info:
            self.processor.process_alerts()
        
        assert "Alert processing failed" in str(exc_info.value)
    
    @patch.object(AlertRuleEvaluator, 'evaluate_all_rules')
    @patch.object(AlertAggregator, 'process_aggregation')
    @patch.object(AlertNoiseReducer, 'process_noise_reduction')
    def test_process_alerts_noise_error(self, mock_noise, mock_agg, mock_rule):
        """Test alert processing fails when noise reducer raises error"""
        mock_rule.return_value = None
        mock_agg.return_value = None
        mock_noise.side_effect = Exception("Noise reduction failed")
        
        with pytest.raises(Exception) as exc_info:
            self.processor.process_alerts()
        
        assert "Alert processing failed" in str(exc_info.value)


class TestAlertRuleEvaluator:
    """Test AlertRuleEvaluator class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.evaluator = AlertRuleEvaluator(self.db)
    
    def test_init(self):
        """Test AlertRuleEvaluator initialization"""
        assert self.evaluator.db == self.db
        assert self.evaluator.now is not None
    
    def test_evaluate_all_rules_empty(self):
        """Test evaluation with no rules"""
        # Mock query to return empty list
        self.db.query.return_value.filter.return_value.all.return_value = []
        
        result = self.evaluator.evaluate_all_rules()
        
        # Should return without errors
        assert result is None
    
    @patch('services.alerts.rule_evaluator.datetime')
    def test_evaluate_severity_threshold_rule(self, mock_datetime):
        """Test evaluation of severity threshold rule"""
        # Setup mock time
        mock_now = datetime.now(_BJT)
        mock_datetime.now.return_value = mock_now
        
        # Mock rule
        mock_rule = Mock()
        mock_rule.id = "rule1"
        mock_rule.name = "Critical Vuln Threshold"
        mock_rule.condition = {"type": "severity_threshold", "severity": "critical", "threshold": 5}
        mock_rule.severity = "high"
        mock_rule.enabled = True
        
        # Mock vulnerability count
        mock_query = Mock()
        mock_query.scalar.return_value = 7  # Above threshold
        self.db.query.return_value.filter.return_value = mock_query
        
        # Mock no existing alerts
        self.db.query.return_value.filter.return_value.first.return_value = None
        
        result = self.evaluator._evaluate_single_rule(mock_rule, mock_now)
        
        # Should create alert
        self.db.add.assert_called_once()
        alert_call = self.db.add.call_args[0][0]
        assert isinstance(alert_call, Alert)
        assert alert_rule.rule_id == "rule1"
        assert alert.severity == "high"


class TestAlertAggregator:
    """Test AlertAggregator class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.aggregator = AlertAggregator(self.db)
    
    def test_init(self):
        """Test AlertAggregator initialization"""
        assert self.aggregator.db == self.db
        assert self.aggregator.now is not None
    
    def test_process_aggregation_empty(self):
        """Test aggregation with no rules"""
        # Mock query to return empty list
        self.db.query.return_value.filter.return_value.all.return_value = []
        
        result = self.aggregator.process_aggregation()
        
        # Should return without errors
        assert result is None


class TestAlertNoiseReducer:
    """Test AlertNoiseReducer class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.noise_reducer = AlertNoiseReducer(self.db)
    
    def test_init(self):
        """Test AlertNoiseReducer initialization"""
        assert self.noise_reducer.db == self.db
        assert self.noise_reducer.now is not None
    
    def test_process_noise_reduction_empty(self):
        """Test noise reduction with no alerts"""
        # Mock queries to return empty results
        self.db.query.return_value.filter.return_value.all.return_value = []
        
        result = self.noise_reducer.process_noise_reduction()
        
        # Should return without errors
        assert result is None
    
    def test_are_similar_true_same_rule(self):
        """Test similarity detection for same rule"""
        alert1 = Mock()
        alert1.rule_id = "rule1"
        alert1.message = "Test alert 1"
        
        alert2 = Mock()
        alert2.rule_id = "rule1"
        alert2.message = "Test alert 2"
        
        result = self.noise_reducer._are_similar(alert1, alert2)
        
        assert result is True
    
    def test_are_similar_true_similar_message(self):
        """Test similarity detection for similar messages"""
        alert1 = Mock()
        alert1.rule_id = "rule1"
        alert1.message = "Critical vulnerability detected"
        
        alert2 = Mock()
        alert2.rule_id = "rule2"
        alert2.message = "Critical vulnerability found"
        
        result = self.noise_reducer._are_similar(alert1, alert2)
        
        assert result is True
    
    def test_are_similar_false_different(self):
        """Test similarity detection for different alerts"""
        alert1 = Mock()
        alert1.rule_id = "rule1"
        alert1.message = "Critical vulnerability"
        alert1.asset_id = "asset1"
        alert1.severity = "critical"
        
        alert2 = Mock()
        alert2.rule_id = "rule2"
        alert2.message = "System update needed"
        alert2.asset_id = "asset2"
        alert2.severity = "low"
        
        result = self.noise_reducer._are_similar(alert1, alert2)
        
        assert result is False
    
    def test_messages_similar_high_similarity(self):
        """Test message similarity with high score"""
        msg1 = "Critical vulnerability detected in system"
        msg2 = "Critical vulnerability found in system"
        
        result = self.noise_reducer._messages_similar(msg1, msg2)
        
        assert result is True
    
    def test_messages_similar_low_similarity(self):
        """Test message similarity with low score"""
        msg1 = "Critical vulnerability detected"
        msg2 = "System update completed successfully"
        
        result = self.noise_reducer._messages_similar(msg1, msg2)
        
        assert result is False
    
    def test_get_severity_level(self):
        """Test severity level mapping"""
        test_cases = [
            ("critical", 4),
            ("high", 3),
            ("medium", 2),
            ("low", 1),
            ("info", 0)
        ]
        
        for severity, expected in test_cases:
            result = self.noise_reducer._get_severity_level(severity)
            assert result == expected


# Legacy function tests
def test_check_alert_rules_backward_compatibility():
    """Test backward compatibility of check_alert_rules function"""
    with patch('services.alerts.processor.AlertProcessor') as mock_processor:
        mock_processor.return_value.process_alerts.return_value = None
        
        from services.alerts.processor import check_alert_rules
        
        db = Mock(spec=Session)
        check_alert_rules(db)
        
        mock_processor.assert_called_once_with(db)
        mock_processor.return_value.process_alerts.assert_called_once()


def test_process_alert_aggregation_backward_compatibility():
    """Test backward compatibility of process_alert_aggregation function"""
    with patch('services.alerts.processor.AlertProcessor') as mock_processor:
        mock_processor.return_value.process_alerts.return_value = None
        
        from services.alerts.processor import process_alert_aggregation
        
        db = Mock(spec=Session)
        process_alert_aggregation(db)
        
        mock_processor.assert_called_once_with(db)
        mock_processor.return_value.process_alerts.assert_called_once()


def test_process_alert_noise_reduction_backward_compatibility():
    """Test backward compatibility of process_alert_noise_reduction function"""
    with patch('services.alerts.processor.AlertProcessor') as mock_processor:
        mock_processor.return_value.process_alerts.return_value = None
        
        from services.alerts.processor import process_alert_noise_reduction
        
        db = Mock(spec=Session)
        process_alert_noise_reduction(db)
        
        mock_processor.assert_called_once_with(db)
        mock_processor.return_value.process_alerts.assert_called_once()