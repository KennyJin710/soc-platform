"""SecOps Platform v5.0 — SQLAlchemy 2.0 Models"""

from models.base import Base, TimestampMixin, SoftDeleteMixin

# v2 modules FIRST — legacy models reference them via relationships
from models.user import User, ApiToken, TokenBlacklist
from models.asset import Asset, AssetTag, AssetGroup, AssetGroupMember
from models.scan import ScanTask, ScanResult, PipelineStage, StageResult, ScanSchedule, ScanStage
from models.vulnerability import Vulnerability, VulnerabilityAsset, VulnHistory
from models.credential import CredentialVault, CredentialUsageLog
from models.alert import AlertRule, Notification
from models.webhook import WebhookConfig, WebhookDeliveryLog
from models.poc import CustomPoc
from models.report import Report
from models.workorder import WorkOrder, WorkOrderLog
from models.threat import ThreatSource, ThreatFeed, IOC, AlertThreatIntel
from models.correlation import CorrelationRule, CorrelationResult, EventAggregation, AggregationRule, AggregationResult
from models.auth_doc import AuthorizationDoc
from models.system import AuditLog, SystemConfig
from models.compliance import ComplianceMapping

# v1 legacy models LAST — they have relationships referencing v2 classes
from models.legacy import (
    DiffReport, VulnStatusHistory, Alert,
    ScanTemplate, AuthCredential, CronSchedule, Remediation,
    ThreatIntel, AssetConnection, AssetCriticalityScore,
    AttackChain, AttackMatrixMapping,
)

__all__ = [
    "Base",
    "TimestampMixin",
    "SoftDeleteMixin",
    # legacy
    "DiffReport", "ScanStage", "VulnStatusHistory", "Alert",
    "ScanTemplate", "AuthCredential", "CronSchedule", "Remediation",
    "ThreatIntel", "AssetConnection", "AssetCriticalityScore",
    "AttackChain", "AttackMatrixMapping",
    # v2
    "User", "ApiToken", "TokenBlacklist",
    "Asset", "AssetTag", "AssetGroup", "AssetGroupMember",
    "ScanTask", "ScanResult", "PipelineStage", "StageResult", "ScanSchedule",
    "Vulnerability", "VulnerabilityAsset", "VulnHistory",
    "CredentialVault", "CredentialUsageLog",
    "AlertRule", "Notification",
    "WebhookConfig", "WebhookDeliveryLog",
    "CustomPoc",
    "Report",
    "WorkOrder", "WorkOrderLog",
    "ThreatSource", "ThreatFeed", "IOC", "AlertThreatIntel",
    "CorrelationRule", "CorrelationResult",
    "EventAggregation", "AggregationRule", "AggregationResult",
    "AuthorizationDoc",
    "AuditLog", "SystemConfig",
    "ComplianceMapping",
]
