"""Main report processor - Refactored from report_engine.py"""
import json
import uuid
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session

from services.reports.data_collector import ReportDataCollector
from services.reports.template_generator import ReportTemplateGenerator


class ReportProcessor:
    """Main report processing orchestrator"""
    
    def __init__(self, db: Session, config: Dict):
        self.db = db
        self.config = config
        self.data_collector = ReportDataCollector(db, config)
        self.template_generator = ReportTemplateGenerator(db, config)
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate complete security report"""
        try:
            # Generate report using template generator
            report = self.template_generator.generate_report()
            
            # Save report to database
            self._save_report(report)
            
            return report
            
        except Exception as e:
            raise Exception(f"Report generation failed: {e}")
    
    def _save_report(self, report: Dict):
        """Save report to database"""
        # Create main report record
        report_record = Report(
            id=str(uuid.uuid4()),
            title=report['metadata']['title'],
            report_type=self.config.get('type', 'security'),
            period=self.config.get('time_range', 'daily'),
            status='generated',
            generated_at=datetime.now(_BJT),
            raw_data=json.dumps(report, ensure_ascii=False, indent=2)
        )
        
        self.db.add(report_record)
        self.db.flush()  # Get ID without committing
        
        # Create report sections
        sections = report.get('sections', [])
        for section in sections:
            section_record = ReportSection(
                id=str(uuid.uuid4()),
                report_id=report_record.id,
                title=section['title'],
                content=json.dumps(section['content'], ensure_ascii=False, indent=2),
                order=section['order'],
                section_type='analysis'
            )
            self.db.add(section_record)
        
        self.db.commit()


# Legacy compatibility functions
def detect_sensitive_ports(db: Session, assets: List[str]) -> List[Dict]:
    """Detect sensitive ports - Legacy function"""
    from services.reports.data_collector import ReportDataCollector
    
    config = {'time_range': 'daily'}
    collector = ReportDataCollector(db, config)
    
    # This would be implemented to detect sensitive ports
    # For now, return empty list
    return []


def detect_weak_passwords(db: Session, assets: List[str]) -> List[Dict]:
    """Detect weak passwords - Legacy function"""
    from services.reports.data_collector import ReportDataCollector
    
    config = {'time_range': 'daily'}
    collector = ReportDataCollector(db, config)
    
    # This would be implemented to detect weak passwords
    # For now, return empty list
    return []


def _classify_headers(headers: Dict) -> Dict:
    """Classify headers - Legacy function"""
    # This would classify HTTP headers
    return {'security_headers': [], 'standard_headers': []}


def _extract_paths(report_data: Dict) -> List[str]:
    """Extract paths - Legacy function"""
    # This would extract paths from report data
    return []


def _build_risk_matrix(vulnerabilities: List[Dict]) -> Dict:
    """Build risk matrix - Legacy function"""
    # This would build a risk matrix
    return {'matrix': []}


def _build_remediation_plan(vulnerabilities: List[Dict]) -> Dict:
    """Build remediation plan - Legacy function"""
    # This would build a remediation plan
    return {'plan': []}


def _build_metrics(data: Dict) -> Dict:
    """Build metrics - Legacy function"""
    # This would build metrics
    return {'metrics': []}


def _get_scan_mode(scan_config: Dict) -> str:
    """Get scan mode - Legacy function"""
    # This would determine scan mode
    return 'comprehensive'


def _get_template_for_mode(mode: str) -> str:
    """Get template for mode - Legacy function"""
    # This would get template based on mode
    return 'default'


def _collect_report_data(db: Session, report_config: Dict) -> Dict:
    """Collect report data - Legacy function"""
    from services.reports.data_collector import ReportDataCollector
    
    collector = ReportDataCollector(db, report_config)
    return collector.collect_all_data()