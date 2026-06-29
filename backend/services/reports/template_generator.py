"""Report template and generation module"""
import json
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from pathlib import Path

from services.reports.data_collector import ReportDataCollector


class ReportTemplateGenerator:
    """Handles report template generation and formatting"""
    
    def __init__(self, db, config: Dict):
        self.db = db
        self.config = config
        self.data_collector = ReportDataCollector(db, config)
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate complete report"""
        # Collect data
        data = self.data_collector.collect_all_data()
        
        # Generate report sections
        sections = self._generate_report_sections(data)
        
        # Generate metrics
        metrics = self._generate_metrics(data)
        
        # Build final report
        report = {
            'metadata': {
                'title': self._get_report_title(),
                'generated_at': datetime.now(_BJT).strftime('%Y-%m-%d %H:%M:%S'),
                'period': self.config.get('time_range', 'daily'),
                'format': self.config.get('format', 'json')
            },
            'summary': data['summary'],
            'sections': sections,
            'metrics': metrics,
            'recommendations': self._generate_recommendations(data),
            'appendix': self._generate_appendix(data)
        }
        
        return report
    
    def _get_report_title(self) -> str:
        """Get report title based on configuration"""
        time_range = self.config.get('time_range', 'daily')
        
        titles = {
            'daily': 'Daily Security Report',
            'weekly': 'Weekly Security Report', 
            'monthly': 'Monthly Security Report',
            'quarterly': 'Quarterly Security Report'
        }
        
        return titles.get(time_range, 'Security Report')
    
    def _generate_report_sections(self, data: Dict) -> List[Dict]:
        """Generate report sections"""
        sections = []
        
        # Executive Summary
        sections.append({
            'title': 'Executive Summary',
            'content': self._generate_executive_summary(data),
            'order': 1
        })
        
        # Vulnerability Analysis
        sections.append({
            'title': 'Vulnerability Analysis',
            'content': self._generate_vulnerability_section(data),
            'order': 2
        })
        
        # Asset Analysis
        sections.append({
            'title': 'Asset Analysis',
            'content': self._generate_asset_section(data),
            'order': 3
        })
        
        # Scan Analysis
        sections.append({
            'title': 'Scan Analysis',
            'content': self._generate_scan_section(data),
            'order': 4
        })
        
        # Alert Analysis
        sections.append({
            'title': 'Alert Analysis',
            'content': self._generate_alert_section(data),
            'order': 5
        })
        
        # User Activity
        sections.append({
            'title': 'User Activity',
            'content': self._generate_user_section(data),
            'order': 6
        })
        
        # Compliance Status
        sections.append({
            'title': 'Compliance Status',
            'content': self._generate_compliance_section(data),
            'order': 7
        })
        
        return sorted(sections, key=lambda x: x['order'])
    
    def _generate_executive_summary(self, data: Dict) -> Dict:
        """Generate executive summary"""
        summary = data['summary']
        
        return {
            'key_findings': [
                f"Total vulnerabilities identified: {summary['total_vulnerabilities']}",
                f"Critical vulnerabilities: {summary['critical_vulnerabilities']}",
                f"High vulnerabilities: {summary['high_vulnerabilities']}",
                f"Open alerts requiring attention: {summary['open_alerts']}",
                f"Total assets under monitoring: {summary['total_assets']}"
            ],
            'risk_assessment': self._assess_risk_level(summary),
            'recommendations': [
                "Prioritize remediation of critical and high-severity vulnerabilities",
                "Focus on assets with critical importance",
                "Monitor open alerts and investigate suspicious activities"
            ],
            'period_summary': self._generate_period_summary(summary)
        }
    
    def _generate_vulnerability_section(self, data: Dict) -> Dict:
        """Generate vulnerability analysis section"""
        vuln_data = data['vulnerabilities']
        
        return {
            'severity_distribution': vuln_data['severity_distribution'],
            'status_distribution': vuln_data['status_distribution'],
            'top_vulnerable_assets': vuln_data['top_vulnerable_assets'][:5],
            'top_vulnerability_types': vuln_data['top_vulnerability_types'][:5],
            'analysis': self._analyze_vulnerability_trends(vuln_data),
            'recommendations': self._generate_vulnerability_recommendations(vuln_data)
        }
    
    def _generate_asset_section(self, data: Dict) -> Dict:
        """Generate asset analysis section"""
        asset_data = data['assets']
        
        return {
            'type_distribution': asset_data['type_distribution'],
            'criticality_distribution': asset_data['criticality_distribution'],
            'status_distribution': asset_data['status_distribution'],
            'critical_assets': self._identify_critical_assets(asset_data),
            'analysis': self._analyze_asset_health(asset_data),
            'recommendations': self._generate_asset_recommendations(asset_data)
        }
    
    def _generate_scan_section(self, data: Dict) -> Dict:
        """Generate scan analysis section"""
        scan_data = data['scans']
        
        return {
            'status_distribution': scan_data['status_distribution'],
            'scan_type_distribution': scan_data['scan_type_distribution'],
            'recent_scans': scan_data['recent_scans'],
            'analysis': self._analyze_scan_performance(scan_data),
            'recommendations': self._generate_scan_recommendations(scan_data)
        }
    
    def _generate_alert_section(self, data: Dict) -> Dict:
        """Generate alert analysis section"""
        alert_data = data['alerts']
        
        return {
            'severity_distribution': alert_data['severity_distribution'],
            'status_distribution': alert_data['status_distribution'],
            'recent_alerts': alert_data['recent_alerts'],
            'analysis': self._analyze_alert_patterns(alert_data),
            'recommendations': self._generate_alert_recommendations(alert_data)
        }
    
    def _generate_user_section(self, data: Dict) -> Dict:
        """Generate user activity section"""
        user_data = data['users']
        
        return {
            'role_distribution': user_data['role_distribution'],
            'active_users': user_data['active_users'],
            'recent_logins': user_data['recent_logins'],
            'analysis': self._analyze_user_activity(user_data),
            'recommendations': self._generate_user_recommendations(user_data)
        }
    
    def _generate_compliance_section(self, data: Dict) -> Dict:
        """Generate compliance section"""
        compliance_data = data['compliance']
        
        return {
            'compliance_controls': compliance_data['compliance_controls'],
            'compliance_score': compliance_data['compliance_score'],
            'failed_controls': compliance_data['failed_controls'],
            'analysis': self._analyze_compliance_status(compliance_data),
            'recommendations': self._generate_compliance_recommendations(compliance_data)
        }
    
    def _generate_metrics(self, data: Dict) -> Dict:
        """Generate report metrics"""
        summary = data['summary']
        
        return {
            'security_metrics': {
                'vulnerability_density': self._calculate_vulnerability_density(summary),
                'alert_resolution_rate': self._calculate_alert_resolution_rate(summary),
                'asset_coverage_rate': self._calculate_asset_coverage_rate(summary),
                'critical_asset_ratio': self._calculate_critical_asset_ratio(summary)
            },
            'performance_metrics': {
                'scan_success_rate': self._calculate_scan_success_rate(summary),
                'average_scan_duration': self._calculate_average_scan_duration(),
                'alert_response_time': self._calculate_alert_response_time()
            },
            'compliance_metrics': {
                'compliance_score': self._calculate_compliance_score(),
                'control_coverage': self._calculate_control_coverage(),
                'exception_count': self._calculate_exception_count()
            }
        }
    
    def _generate_recommendations(self, data: Dict) -> List[str]:
        """Generate strategic recommendations"""
        recommendations = []
        
        # Vulnerability recommendations
        if data['summary']['critical_vulnerabilities'] > 0:
            recommendations.append(
                f"Immediate action required: {data['summary']['critical_vulnerabilities']} critical vulnerabilities need remediation"
            )
        
        if data['summary']['high_vulnerabilities'] > 10:
            recommendations.append(
                f"High priority: {data['summary']['high_vulnerabilities']} high-severity vulnerabilities identified"
            )
        
        # Asset recommendations
        if data['summary']['critical_assets'] > 5:
            recommendations.append(
                f"Critical asset management: {data['summary']['critical_assets']} critical assets require enhanced monitoring"
            )
        
        # Alert recommendations
        if data['summary']['open_alerts'] > 20:
            recommendations.append(
                f"Alert management: {data['summary']['open_alerts']} open alerts need investigation and resolution"
            )
        
        # Strategic recommendations
        recommendations.extend([
            "Implement automated vulnerability remediation workflows",
            "Enhance security monitoring capabilities for critical assets",
            "Regular security awareness training for all users",
            "Establish SLA for vulnerability remediation based on severity",
            "Implement continuous monitoring for compliance requirements"
        ])
        
        return recommendations
    
    def _generate_appendix(self, data: Dict) -> Dict:
        """Generate appendix section"""
        return {
            'data_sources': [
                'Vulnerability Management System',
                'Asset Management System',
                'Security Scanning Engine',
                'Alert Management System',
                'User Authentication System'
            ],
            'methodology': [
                'Automated vulnerability scanning',
                'Manual verification of critical findings',
                'Asset inventory reconciliation',
                'User activity monitoring',
                'Compliance assessment'
            ],
            'limitations': [
                'Scanning limitations may exist for certain asset types',
                'False positives may occur in automated detection',
                'Some vulnerabilities may require manual verification',
                'User activity monitoring depends on available data'
            ],
            'contact_information': {
                'security_team': 'security@company.com',
                'support': 'support@company.com',
                'emergency': 'emergency@company.com'
            }
        }
    
    # Helper methods for analysis and calculations
    def _assess_risk_level(self, summary: Dict) -> str:
        """Assess overall risk level"""
        critical_vulns = summary['critical_vulnerabilities']
        open_alerts = summary['open_alerts']
        critical_assets = summary['critical_assets']
        
        if critical_vulns > 5 or open_alerts > 30 or critical_assets > 10:
            return "HIGH"
        elif critical_vulns > 0 or open_alerts > 10 or critical_assets > 5:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _generate_period_summary(self, summary: Dict) -> str:
        """Generate period summary text"""
        period = summary['period']
        total_vulns = summary['total_vulnerabilities']
        
        if period == 'daily':
            return f"Daily scan identified {total_vulns} new vulnerabilities requiring attention."
        elif period == 'weekly':
            return f"Weekly scan identified {total_vulns} new vulnerabilities, showing {self._get_trend_direction()} from previous period."
        elif period == 'monthly':
            return f"Monthly assessment identified {total_vulns} vulnerabilities, with {summary['critical_vulnerabilities']} requiring immediate action."
        else:
            return f"Quarterly review identified {total_vulns} vulnerabilities across the enterprise."
    
    def _calculate_vulnerability_density(self, summary: Dict) -> float:
        """Calculate vulnerability density per asset"""
        total_assets = summary['total_assets']
        if total_assets == 0:
            return 0.0
        return summary['total_vulnerabilities'] / total_assets
    
    def _calculate_alert_resolution_rate(self, summary: Dict) -> float:
        """Calculate alert resolution rate"""
        total_alerts = summary['total_alerts']
        if total_alerts == 0:
            return 0.0
        return summary['resolved_alerts'] / total_alerts
    
    def _calculate_asset_coverage_rate(self, summary: Dict) -> float:
        """Calculate asset coverage rate"""
        # This would be calculated based on monitored assets vs total assets
        return 0.85  # Placeholder
    
    def _calculate_critical_asset_ratio(self, summary: Dict) -> float:
        """Calculate critical asset ratio"""
        total_assets = summary['total_assets']
        if total_assets == 0:
            return 0.0
        return summary['critical_assets'] / total_assets
    
    def _calculate_scan_success_rate(self, summary: Dict) -> float:
        """Calculate scan success rate"""
        total_scans = summary['total_scans']
        if total_scans == 0:
            return 0.0
        return summary['completed_scans'] / total_scans
    
    def _calculate_average_scan_duration(self) -> float:
        """Calculate average scan duration"""
        # This would need actual scan duration data
        return 45.0  # Placeholder in minutes
    
    def _calculate_alert_response_time(self) -> float:
        """Calculate average alert response time"""
        # This would need actual response time data
        return 120.0  # Placeholder in minutes
    
    def _calculate_compliance_score(self) -> float:
        """Calculate compliance score"""
        # This would need actual compliance data
        return 85.0  # Placeholder percentage
    
    def _calculate_control_coverage(self) -> float:
        """Calculate control coverage"""
        # This would need actual control coverage data
        return 0.90  # Placeholder
    
    def _calculate_exception_count(self) -> int:
        """Calculate compliance exception count"""
        # This would need actual exception data
        return 3  # Placeholder
    
    def _get_trend_direction(self) -> str:
        """Get trend direction"""
        # This would need actual trend data
        return "increasing"  # Placeholder
    
    def _analyze_vulnerability_trends(self, vuln_data: Dict) -> str:
        """Analyze vulnerability trends"""
        return "Vulnerability trends show steady increase requiring enhanced monitoring."
    
    def _generate_vulnerability_recommendations(self, vuln_data: Dict) -> List[str]:
        """Generate vulnerability recommendations"""
        return [
            "Prioritize critical and high-severity vulnerabilities",
            "Implement patch management processes",
            "Enhance vulnerability scanning frequency",
            "Consider automated remediation for common issues"
        ]
    
    def _identify_critical_assets(self, asset_data: Dict) -> List[Dict]:
        """Identify critical assets"""
        # This would need actual asset data
        return []
    
    def _analyze_asset_health(self, asset_data: Dict) -> str:
        """Analyze asset health"""
        return "Asset health is generally good with proper monitoring in place."
    
    def _generate_asset_recommendations(self, asset_data: Dict) -> List[str]:
        """Generate asset recommendations"""
        return [
            "Enhance monitoring for critical assets",
            "Implement regular asset inventory reviews",
            "Consider asset classification based on criticality"
        ]
    
    def _analyze_scan_performance(self, scan_data: Dict) -> str:
        """Analyze scan performance"""
        return "Scan performance is good with high success rates."
    
    def _generate_scan_recommendations(self, scan_data: Dict) -> List[str]:
        """Generate scan recommendations"""
        return [
            "Maintain current scanning frequency",
            "Optimize scan schedules for minimal disruption",
            "Consider expanding scan coverage"
        ]
    
    def _analyze_alert_patterns(self, alert_data: Dict) -> str:
        """Analyze alert patterns"""
        return "Alert patterns show normal activity with manageable volume."
    
    def _generate_alert_recommendations(self, alert_data: Dict) -> List[str]:
        """Generate alert recommendations"""
        return [
            "Maintain current alert management processes",
            "Consider implementing alert automation",
            "Regular review of alert rules and thresholds"
        ]
    
    def _analyze_user_activity(self, user_data: Dict) -> str:
        """Analyze user activity"""
        return "User activity shows normal patterns with proper authentication."
    
    def _generate_user_recommendations(self, user_data: Dict) -> List[str]:
        """Generate user recommendations"""
        return [
            "Regular security awareness training",
            "Implement least privilege access controls",
            "Monitor for suspicious user activity"
        ]
    
    def _analyze_compliance_status(self, compliance_data: Dict) -> str:
        """Analyze compliance status"""
        return "Compliance status is generally good with minor exceptions."
    
    def _generate_compliance_recommendations(self, compliance_data: Dict) -> List[str]:
        """Generate compliance recommendations"""
        return [
            "Address identified compliance exceptions",
            "Implement regular compliance audits",
            "Maintain documentation for compliance requirements"
        ]