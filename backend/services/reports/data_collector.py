"""Report data collection module"""
import uuid
import json
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, desc, asc

from models.models import (
    Asset, Vulnerability, Alert, Scan, User, Report, ReportSection,
    alert_severities, vulnerability_severities, scan_statuses
)


class ReportDataCollector:
    """Handles data collection for report generation"""
    
    def __init__(self, db: Session, report_config: Dict):
        self.db = db
        self.config = report_config
        self.time_range = self._calculate_time_range()
    
    def _calculate_time_range(self) -> Dict:
        """Calculate time range for report data"""
        now = datetime.now(_BJT)
        
        if self.config.get('time_range') == 'weekly':
            start_date = now - timedelta(days=7)
        elif self.config.get('time_range') == 'monthly':
            start_date = now - timedelta(days=30)
        elif self.config.get('time_range') == 'quarterly':
            start_date = now - timedelta(days=90)
        else:  # daily
            start_date = now - timedelta(days=1)
        
        return {
            'start': start_date,
            'end': now,
            'start_str': start_date.strftime('%Y-%m-%d %H:%M:%S'),
            'end_str': now.strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def collect_all_data(self) -> Dict[str, Any]:
        """Collect all data needed for report generation"""
        data = {
            'summary': self._collect_summary_data(),
            'vulnerabilities': self._collect_vulnerability_data(),
            'assets': self._collect_asset_data(),
            'scans': self._collect_scan_data(),
            'alerts': self._collect_alert_data(),
            'users': self._collect_user_data(),
            'compliance': self._collect_compliance_data(),
            'trends': self._collect_trend_data()
        }
        
        return data
    
    def _collect_summary_data(self) -> Dict[str, Any]:
        """Collect summary statistics"""
        query = self.db.query(Vulnerability).filter(
            Vulnerability.created_at >= self.time_range['start'],
            Vulnerability.created_at <= self.time_range['end']
        )
        
        total_vulns = query.count()
        critical_vulns = query.filter(Vulnerability.severity == 'critical').count()
        high_vulns = query.filter(Vulnerability.severity == 'high').count()
        medium_vulns = query.filter(Vulnerability.severity == 'medium').count()
        low_vulns = query.filter(Vulnerability.severity == 'low').count()
        
        scan_query = self.db.query(Scan).filter(
            Scan.created_at >= self.time_range['start'],
            Scan.created_at <= self.time_range['end']
        )
        
        total_scans = scan_query.count()
        completed_scans = scan_query.filter(Scan.status == 'completed').count()
        failed_scans = scan_query.filter(Scan.status == 'failed').count()
        
        alert_query = self.db.query(Alert).filter(
            Alert.created_at >= self.time_range['start'],
            Alert.created_at <= self.time_range['end']
        )
        
        total_alerts = alert_query.count()
        resolved_alerts = alert_query.filter(Alert.status == 'resolved').count()
        open_alerts = alert_query.filter(Alert.status.in_(['new', 'investigating'])).count()
        
        asset_query = self.db.query(Asset)
        total_assets = asset_query.count()
        critical_assets = asset_query.filter(Asset.criticality == 'critical').count()
        high_assets = asset_query.filter(Asset.criticality == 'high').count()
        
        return {
            'total_vulnerabilities': total_vulns,
            'critical_vulnerabilities': critical_vulns,
            'high_vulnerabilities': high_vulns,
            'medium_vulnerabilities': medium_vulns,
            'low_vulnerabilities': low_vulns,
            'total_scans': total_scans,
            'completed_scans': completed_scans,
            'failed_scans': failed_scans,
            'total_alerts': total_alerts,
            'resolved_alerts': resolved_alerts,
            'open_alerts': open_alerts,
            'total_assets': total_assets,
            'critical_assets': critical_assets,
            'high_assets': high_assets,
            'period': self.config.get('time_range', 'daily')
        }
    
    def _collect_vulnerability_data(self) -> Dict[str, Any]:
        """Collect vulnerability data"""
        query = self.db.query(Vulnerability).filter(
            Vulnerability.created_at >= self.time_range['start'],
            Vulnerability.created_at <= self.time_range['end']
        )
        
        # Group by severity
        severity_data = {}
        for severity in ['critical', 'high', 'medium', 'low']:
            count = query.filter(Vulnerability.severity == severity).count()
            severity_data[severity] = count
        
        # Group by status
        status_data = {}
        for status in ['open', 'confirmed', 'fixed', 'false_positive']:
            count = query.filter(Vulnerability.status == status).count()
            status_data[status] = count
        
        # Top vulnerable assets
        vulnerable_assets = self.db.query(
            Asset.hostname,
            Asset.ip_address,
            func.count(Vulnerability.id).label('vuln_count')
        ).join(
            Vulnerability, Asset.id == Vulnerability.asset_id
        ).filter(
            Vulnerability.created_at >= self.time_range['start'],
            Vulnerability.created_at <= self.time_range['end']
        ).group_by(
            Asset.id, Asset.hostname, Asset.ip_address
        ).order_by(
            desc('vuln_count')
        ).limit(10).all()
        
        # Top vulnerability types
        vuln_types = self.db.query(
            Vulnerability.cve_id,
            Vulnerability.name,
            func.count(Vulnerability.id).label('count')
        ).filter(
            Vulnerability.created_at >= self.time_range['start'],
            Vulnerability.created_at <= self.time_range['end']
        ).group_by(
            Vulnerability.cve_id, Vulnerability.name
        ).order_by(
            desc('count')
        ).limit(10).all()
        
        return {
            'severity_distribution': severity_data,
            'status_distribution': status_data,
            'top_vulnerable_assets': [
                {
                    'hostname': asset.hostname,
                    'ip_address': asset.ip_address,
                    'vulnerability_count': asset.vuln_count
                } for asset in vulnerable_assets
            ],
            'top_vulnerability_types': [
                {
                    'cve_id': vuln.cve_id,
                    'name': vuln.name,
                    'count': vuln.count
                } for vuln in vuln_types
            ]
        }
    
    def _collect_asset_data(self) -> Dict[str, Any]:
        """Collect asset data"""
        query = self.db.query(Asset)
        
        # Group by asset type
        type_data = {}
        for asset_type in ['server', 'workstation', 'network', 'application', 'database']:
            count = query.filter(Asset.asset_type == asset_type).count()
            type_data[asset_type] = count
        
        # Group by criticality
        criticality_data = {}
        for criticality in ['critical', 'high', 'medium', 'low']:
            count = query.filter(Asset.criticality == criticality).count()
            criticality_data[criticality] = count
        
        # Group by status
        status_data = {}
        for status in ['active', 'inactive', 'retired']:
            count = query.filter(Asset.status == status).count()
            status_data[status] = count
        
        return {
            'type_distribution': type_data,
            'criticality_distribution': criticality_data,
            'status_distribution': status_data
        }
    
    def _collect_scan_data(self) -> Dict[str, Any]:
        """Collect scan data"""
        query = self.db.query(Scan).filter(
            Scan.created_at >= self.time_range['start'],
            Scan.created_at <= self.time_range['end']
        )
        
        # Group by status
        status_data = {}
        for status in ['completed', 'failed', 'running', 'pending']:
            count = query.filter(Scan.status == status).count()
            status_data[status] = count
        
        # Group by scan type
        scan_type_data = {}
        scan_types = self.db.query(Scan.scan_type).distinct().all()
        for scan_type in scan_types:
            count = query.filter(Scan.scan_type == scan_type[0]).count()
            scan_type_data[scan_type[0]] = count
        
        # Recent scans
        recent_scans = query.order_by(desc(Scan.created_at)).limit(10).all()
        
        return {
            'status_distribution': status_data,
            'scan_type_distribution': scan_type_data,
            'recent_scans': [
                {
                    'id': scan.id,
                    'name': scan.name,
                    'scan_type': scan.scan_type,
                    'status': scan.status,
                    'created_at': scan.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                    'duration': scan.duration
                } for scan in recent_scans
            ]
        }
    
    def _collect_alert_data(self) -> Dict[str, Any]:
        """Collect alert data"""
        query = self.db.query(Alert).filter(
            Alert.created_at >= self.time_range['start'],
            Alert.created_at <= self.time_range['end']
        )
        
        # Group by severity
        severity_data = {}
        for severity in ['critical', 'high', 'medium', 'low']:
            count = query.filter(Alert.severity == severity).count()
            severity_data[severity] = count
        
        # Group by status
        status_data = {}
        for status in ['new', 'investigating', 'resolved', 'false_positive']:
            count = query.filter(Alert.status == status).count()
            status_data[status] = count
        
        # Recent alerts
        recent_alerts = query.order_by(desc(Alert.created_at)).limit(10).all()
        
        return {
            'severity_distribution': severity_data,
            'status_distribution': status_data,
            'recent_alerts': [
                {
                    'id': alert.id,
                    'title': alert.title,
                    'severity': alert.severity,
                    'status': alert.status,
                    'created_at': alert.created_at.strftime('%Y-%m-%d %H:%M:%S')
                } for alert in recent_alerts
            ]
        }
    
    def _collect_user_data(self) -> Dict[str, Any]:
        """Collect user data"""
        query = self.db.query(User)
        
        # Group by role
        role_data = {}
        for role in ['super_admin', 'security_admin', 'security_analyst', 'viewer']:
            count = query.filter(User.role == role).count()
            role_data[role] = count
        
        # Active users
        active_users = query.filter(User.is_active == True).count()
        
        # Recent logins
        recent_logins = self.db.query(
            User.username,
            User.last_login
        ).filter(
            User.last_login >= self.time_range['start']
        ).order_by(
            desc(User.last_login)
        ).limit(10).all()
        
        return {
            'role_distribution': role_data,
            'active_users': active_users,
            'recent_logins': [
                {
                    'username': user.username,
                    'last_login': user.last_login.strftime('%Y-%m-%d %H:%M:%S') if user.last_login else None
                } for user in recent_logins
            ]
        }
    
    def _collect_compliance_data(self) -> Dict[str, Any]:
        """Collect compliance data"""
        # This would collect compliance-related data
        # For now, return empty structure
        return {
            'compliance_controls': [],
            'compliance_score': 0,
            'failed_controls': []
        }
    
    def _collect_trend_data(self) -> Dict[str, Any]:
        """Collect trend data"""
        # This would collect trend analysis data
        # For now, return empty structure
        return {
            'vulnerability_trends': [],
            'scan_trends': [],
            'alert_trends': []
        }