"""SOC Platform — v1 Legacy Models

These classes have no v2 counterpart and remain in active use.
Moved from models/models.py during the v1/v2 consolidation.
"""
import uuid
from datetime import datetime, timezone, timedelta

from sqlalchemy import Column, String, Float, Boolean, Integer, DateTime, Text, ForeignKey
from sqlalchemy import JSON
from sqlalchemy.orm import relationship
from models.base import Base

# 统一使用北京时间 (Asia/Shanghai, UTC+8)
_BJT = timezone(timedelta(hours=8))
def _now():
    return datetime.now(_BJT)


class DiffReport(Base):
    __tablename__ = "diff_reports"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    baseline_scan_id = Column(String(36), nullable=False)
    compare_scan_id = Column(String(36), nullable=False)
    new_hosts = Column(Text, default="")
    gone_hosts = Column(Text, default="")
    new_ports = Column(Text, default="")
    closed_ports = Column(Text, default="")
    new_vulns = Column(Text, default="")
    fixed_vulns = Column(Text, default="")
    severity_changes = Column(Text, default="")
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())


class VulnStatusHistory(Base):
    __tablename__ = "vuln_status_history"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    vuln_id = Column(String(36), ForeignKey("vulnerabilities.id"), nullable=False, index=True)
    from_status = Column(String(32), nullable=False)
    to_status = Column(String(32), nullable=False)
    comment = Column(String(1024), default="")
    changed_by = Column(String(36), default="")
    changed_at = Column(DateTime, default=lambda: _now())


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_id = Column(String(36), ForeignKey("alert_rules.id"), nullable=False)
    title = Column(String(512), nullable=False)
    content = Column(Text, default="")
    severity = Column(String(16), default="medium")
    status = Column(String(16), default="active")
    triggered_at = Column(DateTime, default=lambda: _now())
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String(36), nullable=True)

    # 聚合相关字段
    is_aggregated = Column(Boolean, default=False)
    aggregated_from = Column(JSON, default=list)
    aggregation_id = Column(String(36), ForeignKey("event_aggregations.id"), nullable=True)
    aggregation_type = Column(String(32), nullable=True)
    aggregation_score = Column(Integer, default=0)

    # 处理优先级
    priority_score = Column(Integer, default=0)
    business_impact = Column(String(32), default="medium")

    # 自动分类
    incident_id = Column(String(36), nullable=True)
    correlation_id = Column(String(36), nullable=True)

    # rule relationship removed — use alert.rule_id FK directly


class ScanTemplate(Base):
    __tablename__ = "scan_templates"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(128), nullable=False)
    description = Column(String(512), default="")
    engine = Column(String(32), default="nmap")
    scan_type = Column(String(32), default="quick")
    ports = Column(String(256), default="")
    strategy = Column(String(32), default="")
    config = Column(Text, default="{}")
    is_builtin = Column(Boolean, default=False)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())


class AuthCredential(Base):
    __tablename__ = "auth_credentials"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(128), nullable=False)
    auth_type = Column(String(16), nullable=False)
    username = Column(String(128), nullable=False)
    password = Column(String(512), nullable=False)
    port = Column(Integer, default=22)
    private_key = Column(Text, default="")
    description = Column(String(512), default="")
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())


class CronSchedule(Base):
    __tablename__ = "cron_schedules"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    scan_template_id = Column(String(36), nullable=True)
    target = Column(String(512), nullable=False)
    engine = Column(String(32), nullable=False, default="nmap")
    scan_type = Column(String(32), nullable=False, default="quick")
    cron_expr = Column(String(128), nullable=False)
    enabled = Column(Boolean, default=True)
    last_run_at = Column(DateTime, nullable=True)
    next_run_at = Column(DateTime, nullable=True)
    created_by = Column(String(36), nullable=False)
    created_at = Column(DateTime, default=lambda: _now())


class Remediation(Base):
    __tablename__ = "remediations"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    cve_id = Column(String(32), default="")
    vuln_type = Column(String(32), nullable=False)
    fix_type = Column(String(32), nullable=False)
    title = Column(String(512), nullable=False)
    description = Column(Text, default="")
    steps = Column(Text, default="[]")
    severity = Column(String(16), default="all")
    verified = Column(Boolean, default=False)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


# 威胁情报相关常量（v1 ThreatIntel 使用）
THREAT_INTEL_TYPES = ("ip", "domain", "hash", "url", "email", "file")
THREAT_INTEL_SEVERITY = ("info", "low", "medium", "high", "critical")
THREAT_INTEL_STATUS = ("active", "expired", "retracted", "pending")


class ThreatIntel(Base):
    """威胁情报记录"""
    __tablename__ = "threat_intel"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(512), nullable=False)
    description = Column(Text, default="")
    threat_type = Column(String(64), nullable=False)
    threat_actor = Column(String(128), default="")
    campaign_name = Column(String(256), default="")
    malware_family = Column(String(128), default="")
    attack_tactics = Column(JSON, default=list)
    attack_techniques = Column(JSON, default=list)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    active_until = Column(DateTime, nullable=True)
    affected_industries = Column(JSON, default=list)
    affected_countries = Column(JSON, default=list)
    target_systems = Column(JSON, default=list)
    iocs = Column(JSON, default=list)
    indicators = Column(JSON, default=list)
    recommended_actions = Column(JSON, default=list)
    detection_rules = Column(JSON, default=list)
    mitigation_measures = Column(JSON, default=list)
    severity = Column(String(16), default="medium")
    confidence_score = Column(Float, default=0.0)
    priority_score = Column(Integer, default=0)
    status = Column(String(16), default="active")
    is_public = Column(Boolean, default=True)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    sources = Column(JSON, default=list)
    related_alerts = Column(JSON, default=list)
    related_incidents = Column(JSON, default=list)


class AssetConnection(Base):
    __tablename__ = "asset_connections"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source_asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False, index=True)
    target_asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False, index=True)
    connection_type = Column(String(32), default="network")
    protocol = Column(String(32), default="")
    port = Column(Integer, default=0)
    weight = Column(Float, default=1.0)
    is_active = Column(Boolean, default=True)
    extra_data = Column(JSON, default=dict)
    created_at = Column(DateTime, default=lambda: _now())


class AssetCriticalityScore(Base):
    __tablename__ = "asset_criticality_scores"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    asset_id = Column(String(36), ForeignKey("assets.id"), nullable=False, unique=True, index=True)
    base_score = Column(Float, default=0.0)
    vuln_risk_score = Column(Float, default=0.0)
    business_impact_score = Column(Float, default=0.0)
    exposure_score = Column(Float, default=0.0)
    total_score = Column(Float, default=0.0)
    rating = Column(String(16), default="medium")
    last_calculated_at = Column(DateTime, default=lambda: _now())
    manual_override = Column(Boolean, default=False)
    business_weight_override = Column(Float, nullable=True)
    exposure_override = Column(Float, nullable=True)
    calculated_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


class AttackChain(Base):
    __tablename__ = "attack_chains"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    source_ip = Column(String(45), default="")
    target_asset_id = Column(String(36), ForeignKey("assets.id"), nullable=True)
    steps = Column(JSON, default=list)
    severity = Column(String(16), default="medium")
    status = Column(String(16), default="active")
    detected_at = Column(DateTime, default=lambda: _now())
    created_at = Column(DateTime, default=lambda: _now())


class AttackMatrixMapping(Base):
    __tablename__ = "attack_matrix_mappings"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tactic_id = Column(String(32), nullable=False)
    tactic_name = Column(String(64), nullable=False)
    technique_id = Column(String(32), nullable=False)
    technique_name = Column(String(128), nullable=False)
    alert_id = Column(String(36), nullable=True)
    vuln_id = Column(String(36), nullable=True)
    detection_rule = Column(String(256), default="")
    confidence = Column(Float, default=0.5)
    is_manual = Column(Boolean, default=False)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())


# Event aggregation / alert constants (used by alert_engine, correlation services)
event_aggregation_types = ("temporal", "asset", "rule_based", "threat_actor", "campaign")
alert_severities = ("critical", "high", "medium", "low", "info")
alert_statuses = ("active", "acknowledged", "resolved", "false_positive", "aggregated")
