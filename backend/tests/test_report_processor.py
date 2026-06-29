"""Test cases for report processor"""
import pytest
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from unittest.mock import Mock, patch, MagicMock
from sqlalchemy.orm import Session

from services.reports.processor import ReportProcessor
from services.reports.data_collector import ReportDataCollector
from services.reports.template_generator import ReportTemplateGenerator
from models.models import Report, ReportSection


class TestReportProcessor:
    """Test ReportProcessor class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.config = {'time_range': 'daily', 'format': 'json'}
        self.processor = ReportProcessor(self.db, self.config)
    
    def test_init(self):
        """Test ReportProcessor initialization"""
        assert self.processor.db == self.db
        assert self.processor.config == self.config
        assert isinstance(self.processor.data_collector, ReportDataCollector)
        assert isinstance(self.processor.template_generator, ReportTemplateGenerator)
    
    @patch.object(ReportTemplateGenerator, 'generate_report')
    @patch.object(ReportProcessor, '_save_report')
    def test_generate_report_success(self, mock_save, mock_generate):
        """Test successful report generation"""
        # Mock template generation
        mock_generate.return_value = {
            'metadata': {
                'title': 'Daily Security Report',
                'generated_at': datetime.now(_BJT).strftime('%Y-%m-%d %H:%M:%S'),
                'period': 'daily',
                'format': 'json'
            },
            'summary': {'total_vulnerabilities': 10},
            'sections': [],
            'metrics': {'security_metrics': {}},
            'recommendations': [],
            'appendix': {}
        }
        
        result = self.processor.generate_report()
        
        # Verify methods were called
        mock_generate.assert_called_once()
        mock_save.assert_called_once()
        
        # Verify result structure
        assert 'metadata' in result
        assert 'summary' in result
        assert 'sections' in result
        assert 'metrics' in result
        assert 'recommendations' in result
        assert 'appendix' in result
    
    def test_generate_report_error(self):
        """Test report generation with error"""
        with patch.object(ReportTemplateGenerator, 'generate_report') as mock_generate:
            mock_generate.side_effect = Exception("Template generation failed")
            
            with pytest.raises(Exception) as exc_info:
                self.processor.generate_report()
            
            assert "Report generation failed" in str(exc_info.value)
    
    @patch('uuid.uuid4', return_value='test-uuid')
    def test_save_report(self, mock_uuid):
        """Test report saving to database"""
        # Mock report data
        report_data = {
            'metadata': {
                'title': 'Test Report',
                'generated_at': datetime.now(_BJT).strftime('%Y-%m-%d %H:%M:%S'),
                'period': 'daily',
                'format': 'json'
            },
            'summary': {'total_vulnerabilities': 5},
            'sections': [
                {
                    'title': 'Test Section',
                    'content': {'test': 'data'},
                    'order': 1,
                    'section_type': 'analysis'
                }
            ],
            'metrics': {},
            'recommendations': [],
            'appendix': {}
        }
        
        self.processor._save_report(report_data)
        
        # Verify database operations
        self.db.add.assert_called()
        self.db.commit.assert_called_once()
        
        # Verify the report record was created
        add_calls = self.db.add.call_args_list
        assert len(add_calls) >= 2  # Report + Section
        assert isinstance(add_calls[0][0][0], Report)
        assert isinstance(add_calls[1][0][0], ReportSection)


class TestReportDataCollector:
    """Test ReportDataCollector class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.config = {'time_range': 'daily'}
        self.collector = ReportDataCollector(self.db, self.config)
    
    def test_init(self):
        """Test ReportDataCollector initialization"""
        assert self.collector.db == self.db
        assert self.collector.config == self.config
        assert self.collector.time_range is not None
    
    def test_calculate_time_range_daily(self):
        """Test time range calculation for daily report"""
        config = {'time_range': 'daily'}
        collector = ReportDataCollector(self.db, config)
        
        assert 'start' in collector.time_range
        assert 'end' in collector.time_range
        assert 'start_str' in collector.time_range
        assert 'end_str' in collector.time_range
        assert (collector.time_range['end'] - collector.time_range['start']).days == 1
    
    def test_calculate_time_range_weekly(self):
        """Test time range calculation for weekly report"""
        config = {'time_range': 'weekly'}
        collector = ReportDataCollector(self.db, config)
        
        assert (collector.time_range['end'] - collector.time_range['start']).days == 7
    
    def test_calculate_time_range_monthly(self):
        """Test time range calculation for monthly report"""
        config = {'time_range': 'monthly'}
        collector = ReportDataCollector(self.db, config)
        
        assert (collector.time_range['end'] - collector.time_range['start']).days == 30
    
    def test_collect_all_data(self):
        """Test collection of all report data"""
        # Mock all data collection methods
        with patch.object(self.collector, '_collect_summary_data') as mock_summary, \
             patch.object(self.collector, '_collect_vulnerability_data') as mock_vuln, \
             patch.object(self.collector, '_collect_asset_data') as mock_asset, \
             patch.object(self.collector, '_collect_scan_data') as mock_scan, \
             patch.object(self.collector, '_collect_alert_data') as mock_alert, \
             patch.object(self.collector, '_collect_user_data') as mock_user, \
             patch.object(self.collector, '_collect_compliance_data') as mock_compliance, \
             patch.object(self.collector, '_collect_trend_data') as mock_trends:
            
            mock_summary.return_value = {'total_vulnerabilities': 10}
            mock_vuln.return_value = {'severity_distribution': {'critical': 2}}
            mock_asset.return_value = {'type_distribution': {'server': 5}}
            mock_scan.return_value = {'status_distribution': {'completed': 3}}
            mock_alert.return_value = {'severity_distribution': {'high': 1}}
            mock_user.return_value = {'role_distribution': {'admin': 2}}
            mock_compliance.return_value = {'compliance_score': 85}
            mock_trends.return_value = {'vulnerability_trends': []}
            
            result = self.collector.collect_all_data()
            
            assert 'summary' in result
            assert 'vulnerabilities' in result
            assert 'assets' in result
            assert 'scans' in result
            assert 'alerts' in result
            assert 'users' in result
            assert 'compliance' in result
            assert 'trends' in result
    
    def test_collect_summary_data(self):
        """Test summary data collection"""
        # Mock database queries
        mock_query = Mock()
        mock_query.count.return_value = 15
        self.db.query.return_value.filter.return_value = mock_query
        
        result = self.collector._collect_summary_data()
        
        assert 'total_vulnerabilities' in result
        assert 'critical_vulnerabilities' in result
        assert 'high_vulnerabilities' in result
        assert 'total_assets' in result
        assert 'period' in result
    
    def test_collect_vulnerability_data(self):
        """Test vulnerability data collection"""
        # Mock database queries
        mock_query = Mock()
        mock_query.count.return_value = 8
        mock_query.filter.return_value.count.return_value = 3
        mock_query.filter.return_value.order_by.return_value.limit.return_value.all.return_value = []
        self.db.query.return_value.filter.return_value = mock_query
        
        with patch.object(self.db, 'query') as mock_db_query:
            # Setup mock for group queries
            mock_group_query = Mock()
            mock_group_query.count.return_value = 2
            mock_group_query.filter.return_value.count.return_value = 1
            mock_group_query.order_by.return_value.limit.return_value.all.return_value = []
            mock_db_query.return_value.filter.return_value.group_by.return_value.all.return_value = []
            
            result = self.collector._collect_vulnerability_data()
            
            assert 'severity_distribution' in result
            assert 'status_distribution' in result
            assert 'top_vulnerable_assets' in result
            assert 'top_vulnerability_types' in result
    
    def test_collect_asset_data(self):
        """Test asset data collection"""
        # Mock database queries
        with patch.object(self.db, 'query') as mock_query:
            mock_asset_query = Mock()
            mock_asset_query.count.return_value = 20
            mock_query.return_value = mock_asset_query
            
            # Mock group queries
            mock_group_query = Mock()
            mock_group_query.count.return_value = 5
            mock_query.return_value.filter.return_value = mock_group_query
            
            result = self.collector._collect_asset_data()
            
            assert 'type_distribution' in result
            assert 'criticality_distribution' in result
            assert 'status_distribution' in result
    
    def test_collect_scan_data(self):
        """Test scan data collection"""
        # Mock database queries
        mock_query = Mock()
        mock_query.count.return_value = 12
        mock_query.filter.return_value.all.return_value = []
        self.db.query.return_value.filter.return_value = mock_query
        
        result = self.collector._collect_scan_data()
        
        assert 'status_distribution' in result
        assert 'scan_type_distribution' in result
        assert 'recent_scans' in result
    
    def test_collect_alert_data(self):
        """Test alert data collection"""
        # Mock database queries
        mock_query = Mock()
        mock_query.count.return_value = 6
        mock_query.filter.return_value.all.return_value = []
        self.db.query.return_value.filter.return_value = mock_query
        
        result = self.collector._collect_alert_data()
        
        assert 'severity_distribution' in result
        assert 'status_distribution' in result
        assert 'recent_alerts' in result
    
    def test_collect_user_data(self):
        """Test user data collection"""
        # Mock database queries
        mock_query = Mock()
        mock_query.count.return_value = 8
        self.db.query.return_value = mock_query
        
        with patch.object(self.db, 'query') as mock_db_query:
            mock_user_query = Mock()
            mock_user_query.count.return_value = 6
            mock_db_query.return_value = mock_user_query
            
            result = self.collector._collect_user_data()
            
            assert 'role_distribution' in result
            assert 'active_users' in result
            assert 'recent_logins' in result
    
    def test_collect_compliance_data(self):
        """Test compliance data collection"""
        result = self.collector._collect_compliance_data()
        
        assert 'compliance_controls' in result
        assert 'compliance_score' in result
        assert 'failed_controls' in result
    
    def test_collect_trend_data(self):
        """Test trend data collection"""
        result = self.collector._collect_trend_data()
        
        assert 'vulnerability_trends' in result
        assert 'scan_trends' in result
        assert 'alert_trends' in result


class TestReportTemplateGenerator:
    """Test ReportTemplateGenerator class"""
    
    def setup_method(self):
        """Setup test fixtures"""
        self.db = Mock(spec=Session)
        self.config = {'time_range': 'daily', 'format': 'json'}
        self.template_gen = ReportTemplateGenerator(self.db, self.config)
    
    def test_init(self):
        """Test ReportTemplateGenerator initialization"""
        assert self.template_gen.db == self.db
        assert self.template_gen.config == self.config
        assert isinstance(self.template_gen.data_collector, ReportDataCollector)
    
    @patch.object(ReportDataCollector, 'collect_all_data')
    def test_generate_report(self, mock_collect):
        """Test report generation"""
        # Mock collected data
        mock_collect.return_value = {
            'summary': {
                'total_vulnerabilities': 10,
                'critical_vulnerabilities': 2,
                'period': 'daily'
            },
            'vulnerabilities': {
                'severity_distribution': {'critical': 2},
                'status_distribution': {'open': 2}
            },
            'assets': {'type_distribution': {'server': 5}},
            'scans': {'status_distribution': {'completed': 3}},
            'alerts': {'severity_distribution': {'high': 1}},
            'users': {'role_distribution': {'admin': 2}},
            'compliance': {'compliance_score': 85},
            'trends': {'vulnerability_trends': []}
        }
        
        result = self.template_gen.generate_report()
        
        assert 'metadata' in result
        assert 'summary' in result
        assert 'sections' in result
        assert 'metrics' in result
        assert 'recommendations' in result
        assert 'appendix' in result
    
    def test_get_report_title(self):
        """Test report title generation"""
        test_cases = [
            ('daily', 'Daily Security Report'),
            ('weekly', 'Weekly Security Report'),
            ('monthly', 'Monthly Security Report'),
            ('quarterly', 'Quarterly Security Report'),
            ('unknown', 'Security Report')  # Default
        ]
        
        for time_range, expected in test_cases:
            config = {'time_range': time_range}
            template_gen = ReportTemplateGenerator(self.db, config)
            result = template_gen._get_report_title()
            assert result == expected
    
    def test_generate_report_sections(self):
        """Test report section generation"""
        # Mock data
        data = {
            'summary': {'total_vulnerabilities': 10},
            'vulnerabilities': {'severity_distribution': {'critical': 2}},
            'assets': {'type_distribution': {'server': 5}},
            'scans': {'status_distribution': {'completed': 3}},
            'alerts': {'severity_distribution': {'high': 1}},
            'users': {'role_distribution': {'admin': 2}},
            'compliance': {'compliance_score': 85},
            'trends': {'vulnerability_trends': []}
        }
        
        sections = self.template_gen._generate_report_sections(data)
        
        assert len(sections) == 7  # Number of section types
        assert all('title' in section for section in sections)
        assert all('content' in section for section in sections)
        assert all('order' in section for section in sections)
        
        # Should be sorted by order
        sections_sorted = sorted(sections, key=lambda x: x['order'])
        assert sections == sections_sorted
    
    def test_generate_executive_summary(self):
        """Test executive summary generation"""
        data = {
            'summary': {
                'total_vulnerabilities': 10,
                'critical_vulnerabilities': 2,
                'high_vulnerabilities': 3,
                'open_alerts': 5,
                'total_assets': 20
            }
        }
        
        result = self.template_gen._generate_executive_summary(data)
        
        assert 'key_findings' in result
        assert 'risk_assessment' in result
        assert 'recommendations' in result
        assert 'period_summary' in result
        
        # Check key findings
        assert len(result['key_findings']) == 5
        assert any("Total vulnerabilities" in finding for finding in result['key_findings'])
    
    def test_assess_risk_level(self):
        """Test risk level assessment"""
        # High risk case
        summary_high = {
            'critical_vulnerabilities': 6,
            'open_alerts': 31,
            'critical_assets': 11
        }
        assert self.template_gen._assess_risk_level(summary_high) == "HIGH"
        
        # Medium risk case
        summary_medium = {
            'critical_vulnerabilities': 1,
            'open_alerts': 11,
            'critical_assets': 6
        }
        assert self.template_gen._assess_risk_level(summary_medium) == "MEDIUM"
        
        # Low risk case
        summary_low = {
            'critical_vulnerabilities': 0,
            'open_alerts': 5,
            'critical_assets': 2
        }
        assert self.template_gen._assess_risk_level(summary_low) == "LOW"
    
    def test_generate_recommendations(self):
        """Test recommendation generation"""
        data = {
            'summary': {
                'critical_vulnerabilities': 6,
                'high_vulnerabilities': 12,
                'open_alerts': 25,
                'critical_assets': 15
            }
        }
        
        recommendations = self.template_gen._generate_recommendations(data)
        
        assert len(recommendations) >= 5  # Should have several recommendations
        assert any("critical vulnerabilities" in rec for rec in recommendations)
        assert any("high-severity vulnerabilities" in rec for rec in recommendations)
        assert any("open alerts" in rec for rec in recommendations)


# Legacy function tests
def test_detect_sensitive_ports_backward_compatibility():
    """Test backward compatibility of detect_sensitive_ports function"""
    from services.reports.processor import detect_sensitive_ports
    
    db = Mock(spec=Session)
    assets = ['asset1', 'asset2']
    
    result = detect_sensitive_ports(db, assets)
    
    # Should return empty list for now
    assert result == []


def test_detect_weak_passwords_backward_compatibility():
    """Test backward compatibility of detect_weak_passwords function"""
    from services.reports.processor import detect_weak_passwords
    
    db = Mock(spec=Session)
    assets = ['asset1', 'asset2']
    
    result = detect_weak_passwords(db, assets)
    
    # Should return empty list for now
    assert result == []


def test_generate_report_backward_compatibility():
    """Test backward compatibility of generate_report function"""
    with patch('services.reports.processor.ReportProcessor') as mock_processor:
        mock_processor.return_value.generate_report.return_value = {'test': 'result'}
        
        from services.reports.processor import generate_report
        
        db = Mock(spec=Session)
        config = {'time_range': 'daily'}
        result = generate_report(db, config)
        
        mock_processor.assert_called_once_with(db, config)
        assert result == {'test': 'result'}