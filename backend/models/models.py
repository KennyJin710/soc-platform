"""SOC Platform — models.py (backward-compatibility re-exports)

All model classes have been moved to dedicated v2 modules or legacy.py.
This file exists solely so that from models.models import User still works.

IMPORTANT: v2 modules must be imported before legacy to ensure SQLAlchemy
relationship resolution works (legacy classes like Alert reference AlertRule).
"""
# v2 modules FIRST
from models.user import User
from models.asset import Asset
from models.scan import ScanTask, ScanResult, ScanStage
from models.vulnerability import Vulnerability
from models.alert import AlertRule
from models.workorder import WorkOrder, WorkOrderLog
from models.system import AuditLog
from models.threat import ThreatSource, ThreatFeed, IOC, AlertThreatIntel
from models.correlation import (
    CorrelationRule, CorrelationResult,
    EventAggregation, AggregationRule, AggregationResult,
)

# v1-only classes (no v2 counterpart) — imported AFTER v2 modules
from models.legacy import (
    DiffReport, VulnStatusHistory, Alert,
    ScanTemplate, AuthCredential, CronSchedule, Remediation,
    ThreatIntel, AssetConnection, AssetCriticalityScore,
    AttackChain, AttackMatrixMapping,
)

# v1 constants (kept for backward compat)
from models.legacy import (
    THREAT_INTEL_TYPES, THREAT_INTEL_SEVERITY, THREAT_INTEL_STATUS,
    alert_severities, alert_statuses, event_aggregation_types,
)
