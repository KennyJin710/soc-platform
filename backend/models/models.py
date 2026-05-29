import uuid
from datetime import datetime, timezone, timedelta

# 统一使用北京时间 (Asia/Shanghai, UTC+8)
_BJT = timezone(timedelta(hours=8))
def _now(): return datetime.now(_BJT)
from sqlalchemy import Column, String, Float, Boolean, Integer, DateTime, Text, ForeignKey, Enum
from sqlalchemy import JSON
from sqlalchemy.orm import relationship
from core.database import Base

VULN_STATUS_ENUM = ("discovered", "confirmed", "pending_fix", "fixing", "pending_verify", "verified", "failed_verify", "closed", "false_positive")


class User(Base):
    __tablename__ = "users"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(128), nullable=False)
    role = Column(String(32), nullable=False, default="viewer")
    display_name = Column(String(128), default="")
    email = Column(String(256), default="")
    is_active = Column(Boolean, default=True)
    failed_login = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


class Asset(Base):
    __tablename__ = "assets"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    ip_address = Column(String(45), nullable=False, index=True)
    name = Column(String(255), default="")
    hostname = Column(String(256), default="")
    asset_type = Column(String(32), default="server")
    os = Column(String(128), default="")
    business_unit = Column(String(128), default="")
    location = Column(String(256), default="")
    owner = Column(String(128), default="")
    status = Column(String(16), default="unknown")
    criticality = Column(String(16), default="medium")
    tags = Column(JSON, default=list)
    os_info = Column(String(256), default="")
    device_type = Column(String(32), default="")
    vendor = Column(String(128), default="")
    mac_address = Column(String(64), default="")
    fingerprint = Column(String(64), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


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


# Scan mode: discovery (host find only), assessment (vuln scan), penetration (exploit)
SCAN_MODE_ENUM = ("discovery", "assessment", "penetration")
# Stage status within a pipeline
STAGE_STATUS_ENUM = ("pending", "running", "completed", "failed", "skipped", "paused")


class ScanTask(Base):
    __tablename__ = "scan_tasks"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    target = Column(String(512), nullable=False)
    scan_type = Column(String(16), default="quick")
    ports = Column(String(256), default="")
    exclude_ports = Column(String(256), default="")  # P0-2: 排除端口白名单
    strategy = Column(String(64), default="")
    status = Column(String(16), default="pending")
    progress = Column(Integer, default=0)
    engine = Column(String(32), default="nmap")
    cve_id = Column(String(32), default="")
    vuln_name = Column(String(128), default="")
    db_type = Column(String(32), default="")
    # NOTE: db_password/db_username removed in v4.0.3 — use credential_id instead
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    result_summary = Column(JSON, default=dict)
    created_by = Column(String(36), ForeignKey("users.id"))
    credential_id = Column(String(36), nullable=True)
    schedule = Column(String(256), default="")
    created_at = Column(DateTime, default=lambda: _now())
    results = relationship("ScanResult", back_populates="task", cascade="all, delete-orphan")
    # --- v4.1.0 Pipeline support ---
    mode = Column(String(16), default=None, nullable=True)  # discovery/assessment/penetration（None=单引擎模式）
    stages = relationship("ScanStage", back_populates="task", cascade="all, delete-orphan", order_by="ScanStage.order")
    environment_type = Column(String(32), default="")  # store/office/idc/web


class ScanStage(Base):
    __tablename__ = "scan_stages"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id = Column(String(36), ForeignKey("scan_tasks.id"), nullable=False, index=True)
    order = Column(Integer, nullable=False, default=0)
    name = Column(String(64), nullable=False)         # e.g. "discovery", "service_scan", "vuln_scan"
    engine = Column(String(32), nullable=False)       # e.g. "masscan", "nmap", "nuclei"
    config = Column(JSON, default=dict)               # engine-specific params: ports, rate, templates...
    status = Column(String(16), default="pending")   # pending/running/completed/failed/skipped/paused
    progress = Column(Integer, default=0)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    result_summary = Column(JSON, default=dict)       # stage output: alive_hosts, findings_count...
    error = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: _now())
    task = relationship("ScanTask", back_populates="stages")


class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id = Column(String(36), ForeignKey("scan_tasks.id"), nullable=False)
    ip = Column(String(45), nullable=False)
    port = Column(Integer, nullable=False)
    protocol = Column(String(8), default="tcp")
    service = Column(String(128), default="")
    version = Column(String(256), default="")
    state = Column(String(16), default="open")
    script_output = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: _now())
    task = relationship("ScanTask", back_populates="results")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(512), nullable=False)
    cve_id = Column(String(32), default="")
    cvss_score = Column(Float, default=0.0)
    severity = Column(String(16), default="info")
    description = Column(Text, default="")
    affected_asset = Column(String(36), ForeignKey("assets.id"))
    remediation = Column(Text, default="")
    reference = Column(String(512), default="")
    status = Column(Enum(*VULN_STATUS_ENUM, name="vuln_status"), nullable=False, default="discovered")
    assigned_to = Column(String(36), ForeignKey("users.id"))
    status_history = relationship("VulnStatusHistory", backref="vulnerability", cascade="all, delete-orphan")
    sla_deadline = Column(DateTime, nullable=True)
    sla_priority = Column(String(16), default="medium")
    risk_score = Column(Float, default=0.0)
    source = Column(String(64), default="")
    source_task_id = Column(String(36), nullable=True)
    notes = Column(JSON, default=list)
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


class VulnStatusHistory(Base):
    __tablename__ = "vuln_status_history"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    vuln_id = Column(String(36), ForeignKey("vulnerabilities.id"), nullable=False, index=True)
    from_status = Column(String(32), nullable=False)
    to_status = Column(String(32), nullable=False)
    comment = Column(String(1024), default="")
    changed_by = Column(String(36), default="")
    changed_at = Column(DateTime, default=lambda: _now())


class AlertRule(Base):
    __tablename__ = "alert_rules"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    condition = Column(JSON, default=dict)
    severity = Column(String(16), default="medium")
    channel = Column(String(32), default="webhook")
    channel_config = Column(JSON, default=dict)
    enabled = Column(Boolean, default=True)
    cooldown_minutes = Column(Integer, default=30)
    created_at = Column(DateTime, default=lambda: _now())
    alerts = relationship("Alert", back_populates="rule", cascade="all, delete-orphan")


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
    aggregated_from = Column(JSON, default=list)  # 聚合来源告警ID列表
    aggregation_id = Column(String(36), ForeignKey("event_aggregations.id"), nullable=True)  # 聚合事件ID
    aggregation_type = Column(String(32), nullable=True)  # 聚合类型: temporal, asset, rule_based
    aggregation_score = Column(Integer, default=0)  # 聚合分数
    
    # 处理优先级
    priority_score = Column(Integer, default=0)  # 处理优先级分数
    business_impact = Column(String(32), default="medium")  # 业务影响
    
    # 自动分类
    incident_id = Column(String(36), nullable=True)  # 关联事件ID
    correlation_id = Column(String(36), nullable=True)  # 关联ID
    
    rule = relationship("AlertRule", back_populates="alerts")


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


class WorkOrderLog(Base):
    __tablename__ = "workorder_logs"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    order_id = Column(String(36), ForeignKey("work_orders.id"), nullable=False, index=True)
    action = Column(String(32), nullable=False)
    detail = Column(Text, default="")
    operator = Column(String(36), nullable=False)
    created_at = Column(DateTime, default=lambda: _now())


class WorkOrder(Base):
    __tablename__ = "work_orders"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    order_no = Column(String(20), unique=True, nullable=False, index=True)
    vuln_id = Column(String(36), ForeignKey("vulnerabilities.id"), nullable=False, index=True)
    title = Column(String(512), nullable=False)
    description = Column(Text, default="")
    affected_asset = Column(String(36), default="")
    severity = Column(String(16), default="info")
    priority = Column(String(16), default="medium")
    status = Column(String(16), default="pending")
    assigned_to = Column(String(36), nullable=True)
    deadline = Column(DateTime, nullable=True)
    internal_notes = Column(Text, default="")
    created_by = Column(String(36), nullable=False)
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    closed_at = Column(DateTime, nullable=True)
    logs = relationship("WorkOrderLog", backref="work_order", cascade="all, delete-orphan")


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


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, nullable=False)
    username = Column(String(64), nullable=False)
    action = Column(String(64), nullable=False)
    resource_type = Column(String(64), default="")
    resource_id = Column(String(36), default="")
    detail = Column(JSON, default=dict)
    ip_address = Column(String(45), default="")
    hash = Column(String(64), nullable=False)


# 威胁情报相关模型
THREAT_INTEL_TYPES = ("ip", "domain", "hash", "url", "email", "file")
THREAT_INTEL_SEVERITY = ("info", "low", "medium", "high", "critical")
THREAT_INTEL_STATUS = ("active", "expired", "retracted", "pending")
THREAT_FEED_TYPES = ("taxii", "stix", "csv", "api", "manual")
IOC_TYPES = ("ipv4", "ipv6", "domain", "url", "file_hash_md5", "file_hash_sha1", "file_hash_sha256", "email")


class ThreatSource(Base):
    """威胁情报源"""
    __tablename__ = "threat_sources"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False, unique=True)
    display_name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    source_type = Column(String(32), default="api")  # api, file, manual
    base_url = Column(String(512), default="")
    api_key = Column(String(512), default="")
    config = Column(JSON, default=dict)  # 源特定配置
    is_active = Column(Boolean, default=True)
    last_sync_at = Column(DateTime, nullable=True)
    sync_interval = Column(Integer, default=3600)  # 同步间隔（秒）
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    
    # 关联关系
    feeds = relationship("ThreatFeed", back_populates="source")
    iocs = relationship("IOC", back_populates="source")


class ThreatFeed(Base):
    """威胁情报数据源"""
    __tablename__ = "threat_feeds"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    source_id = Column(String(36), ForeignKey("threat_sources.id"), nullable=False)
    feed_type = Column(String(32), default="api")
    description = Column(Text, default="")
    config = Column(JSON, default=dict)  # 源特定配置
    update_schedule = Column(String(128), default="")  # cron 表达式
    is_active = Column(Boolean, default=True)
    last_update_at = Column(DateTime, nullable=True)
    next_update_at = Column(DateTime, nullable=True)
    total_iocs = Column(Integer, default=0)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    
    # 关联关系
    source = relationship("ThreatSource", back_populates="feeds")
    iocs = relationship("IOC", back_populates="feed")


class IOC(Base):
    """入侵指标"""
    __tablename__ = "iocs"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    value = Column(String(512), nullable=False, index=True)  # IOC 值
    ioc_type = Column(String(32), nullable=False, index=True)  # IOC 类型
    source_id = Column(String(36), ForeignKey("threat_sources.id"))
    feed_id = Column(String(36), ForeignKey("threat_feeds.id"))
    
    # 威胁情报信息
    threat_type = Column(String(64), default="")  # 威胁类型
    threat_actor = Column(String(128), default="")  # 威胁行为者
    malware_family = Column(String(128), default="")  # 恶意软件家族
    description = Column(Text, default="")  # 描述信息
    confidence_score = Column(Float, default=0.0)  # 置信度分数 0-100
    severity = Column(String(16), default="medium")  # 严重程度
    
    # 状态信息
    status = Column(String(16), default="active")
    first_seen = Column(DateTime, nullable=True)  # 首次发现时间
    last_seen = Column(DateTime, nullable=True)  # 最后发现时间
    expiration_date = Column(DateTime, nullable=True)  # 过期时间
    
    # 标签和分类
    tags = Column(JSON, default=list)
    categories = Column(JSON, default=list)  # 分类信息
    references = Column(JSON, default=list)  # 参考资料
    
    # 关联信息
    related_alerts = Column(JSON, default=list)  # 关联的告警ID列表
    related_vulnerabilities = Column(JSON, default=list)  # 关联的漏洞ID列表
    
    # 元数据
    raw_data = Column(JSON, default=dict)  # 原始数据
    context = Column(JSON, default=dict)  # 上下文信息
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    
    # 关联关系
    source = relationship("ThreatSource", back_populates="iocs")
    feed = relationship("ThreatFeed", back_populates="iocs")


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
    attack_tactics = Column(JSON, default=list)  # MITRE ATT&CK 战术
    attack_techniques = Column(JSON, default=list)  # MITRE ATT&CK 技术
    
    # 时间范围
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    active_until = Column(DateTime, nullable=True)
    
    # 影响范围
    affected_industries = Column(JSON, default=list)
    affected_countries = Column(JSON, default=list)
    target_systems = Column(JSON, default=list)
    
    # 威胁指标
    iocs = Column(JSON, default=list)  # 关联的IOC列表
    indicators = Column(JSON, default=list)  # 其他指标
    
    # 响应建议
    recommended_actions = Column(JSON, default=list)
    detection_rules = Column(JSON, default=list)
    mitigation_measures = Column(JSON, default=list)
    
    # 威胁等级
    severity = Column(String(16), default="medium")
    confidence_score = Column(Float, default=0.0)
    priority_score = Column(Integer, default=0)  # 优先级评分
    
    # 状态
    status = Column(String(16), default="active")
    is_public = Column(Boolean, default=True)  # 是否公开
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    sources = Column(JSON, default=list)  # 来源列表
    
    # 关联信息
    related_alerts = Column(JSON, default=list)  # 关联的告警ID列表
    related_incidents = Column(JSON, default=list)  # 关联的事件ID列表


class AlertThreatIntel(Base):
    """告警与威胁情报关联"""
    __tablename__ = "alert_threat_intel"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id = Column(String(36), ForeignKey("alerts.id"), nullable=False)
    threat_intel_id = Column(String(36), ForeignKey("threat_intel.id"), nullable=False)
    ioc_id = Column(String(36), ForeignKey("iocs.id"))
    
    # 关联信息
    match_type = Column(String(32), default="exact")  # exact, fuzzy, partial
    match_confidence = Column(Float, default=0.0)
    correlation_score = Column(Integer, default=0)  # 关联分数
    
    # 状态
    is_processed = Column(Boolean, default=False)
    processed_at = Column(DateTime, nullable=True)
    processed_by = Column(String(36), nullable=True)
    notes = Column(Text, default="")
    
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    
    # 关联关系
    alert = relationship("Alert")
    threat_intel = relationship("ThreatIntel")
    ioc = relationship("IOC")


# 事件聚合相关枚举
event_aggregation_types = ("temporal", "asset", "rule_based", "threat_actor", "campaign")
alert_severities = ("critical", "high", "medium", "low", "info")
alert_statuses = ("active", "acknowledged", "resolved", "false_positive", "aggregated")


class EventAggregation(Base):
    """事件聚合"""
    __tablename__ = "event_aggregations"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(512), nullable=False)
    description = Column(Text, default="")
    aggregation_type = Column(String(32), nullable=False)
    
    # 时间范围
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    
    # 影响范围
    affected_assets = Column(JSON, default=list)
    affected_rules = Column(JSON, default=list)
    affected_sources = Column(JSON, default=list)
    
    # 告警统计
    total_alerts = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    
    # 威胁情报关联
    related_threat_intel = Column(JSON, default=list)
    threat_actors = Column(JSON, default=list)
    malware_families = Column(JSON, default=list)
    
    # 评估信息
    severity = Column(String(16), default="medium")
    confidence_score = Column(Float, default=0.0)
    priority_score = Column(Integer, default=0)
    
    # 处理状态
    status = Column(String(16), default="active")
    is_public = Column(Boolean, default=True)
    
    # 关联信息
    related_incidents = Column(JSON, default=list)
    
    extra_data = Column(JSON, default=dict)
    
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String(36), nullable=True)
    
    # 关联关系
    rule_id = Column(String(36), ForeignKey("aggregation_rules.id"), nullable=True)
    alerts = relationship("Alert", foreign_keys="Alert.aggregation_id", backref="aggregation")
    rule = relationship("AggregationRule", back_populates="aggregations")
    
    @property
    def severity_distribution(self):
        return {
            "critical": self.critical_count,
            "high": self.high_count,
            "medium": self.medium_count,
            "low": self.low_count,
            "total": self.total_alerts
        }


class AggregationRule(Base):
    """聚合规则"""
    __tablename__ = "aggregation_rules"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    aggregation_type = Column(String(32), nullable=False)
    
    # 规则条件
    conditions = Column(JSON, default=list)  # 聚合条件
    time_window = Column(Integer, default=3600)  # 时间窗口（秒）
    max_alerts = Column(Integer, default=100)  # 最大告警数量
    
    # 聚合策略
    strategy = Column(String(32), default="merge")  # merge, keep_separate, group_by
    merge_logic = Column(JSON, default=dict)  # 合并逻辑
    
    # 分级策略
    severity_logic = Column(JSON, default=dict)  # 严重程度计算逻辑
    priority_logic = Column(JSON, default=dict)  # 优先级计算逻辑
    
    # 降噪规则
    noise_reduction = Column(JSON, default=dict)  # 降噪配置
    
    # 自动处理
    auto_process = Column(Boolean, default=False)
    auto_assign = Column(String(36), nullable=True)
    auto_escalate = Column(Boolean, default=False)
    
    # 启用状态
    is_active = Column(Boolean, default=True)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())
    
    # 关联关系
    aggregations = relationship("EventAggregation", back_populates="rule")


class AggregationResult(Base):
    """聚合结果"""
    __tablename__ = "aggregation_results"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    aggregation_id = Column(String(36), ForeignKey("event_aggregations.id"), nullable=False)
    rule_id = Column(String(36), ForeignKey("aggregation_rules.id"), nullable=True)
    
    # 结果数据
    result_data = Column(JSON, default=dict)
    
    # 处理结果
    processed_alerts = Column(JSON, default=list)  # 处理的告警ID列表
    merged_alerts = Column(JSON, default=list)  # 合并的告警ID列表
    
    # 效果评估
    reduction_count = Column(Integer, default=0)  # 减少的告警数量
    false_positive_count = Column(Integer, default=0)  # 识别的误报数量
    
    # 执行状态
    execution_time = Column(Float, nullable=True)  # 执行时间（秒）
    status = Column(String(16), default="pending")  # pending, success, failed
    error_message = Column(Text, default="")
    
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


class CorrelationRule(Base):
    __tablename__ = "correlation_rules"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    rule_type = Column(String(32), default="asset_vuln")
    conditions = Column(JSON, default=list)
    weight = Column(Float, default=1.0)
    is_active = Column(Boolean, default=True)
    created_by = Column(String(36), default="")
    created_at = Column(DateTime, default=lambda: _now())
    updated_at = Column(DateTime, default=lambda: _now(), onupdate=lambda: _now())


class CorrelationResult(Base):
    __tablename__ = "correlation_results"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source_type = Column(String(32), nullable=False)
    source_id = Column(String(36), nullable=False)
    target_type = Column(String(32), nullable=False)
    target_id = Column(String(36), nullable=False)
    correlation_score = Column(Float, default=0.0)
    correlation_type = Column(String(32), default="rule")
    rule_id = Column(String(36), nullable=True)
    shared_attributes = Column(JSON, default=list)
    temporal_score = Column(Float, default=0.0)
    extra_data = Column(JSON, default=dict)
    created_at = Column(DateTime, default=lambda: _now())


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
