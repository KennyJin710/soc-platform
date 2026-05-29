"""Pipeline engine — orchestrate multi-stage scan workflows."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from models.scan import ScanTask, PipelineStage, StageResult, ScanResult
from services.engines import ENGINE_MAP

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


# ---------------------------------------------------------------------------
# Pipeline Definitions
# ---------------------------------------------------------------------------

PIPELINE_DEFINITIONS = {
    "discovery": [
        {
            "name": "host_discovery",
            "engine": "masscan",
            "required": True,
            "description": "高速主机发现",
            "params": {"scan_type": "discovery"},
        },
        {
            "name": "service_scan",
            "engine": "nmap",
            "required": True,
            "description": "服务识别",
            "params": {"scan_type": "service"},
        },
    ],
    "assessment": [
        {
            "name": "host_discovery",
            "engine": "masscan",
            "required": True,
            "description": "高速主机发现",
            "params": {"scan_type": "discovery"},
        },
        {
            "name": "service_scan",
            "engine": "nmap",
            "required": True,
            "description": "服务识别",
            "params": {"scan_type": "service"},
        },
        {
            "name": "vuln_scan",
            "engine": "nuclei",
            "required": True,
            "description": "漏洞扫描",
            "params": {},
        },
    ],
    "penetration": [
        {
            "name": "host_discovery",
            "engine": "masscan",
            "required": True,
            "description": "高速主机发现",
            "params": {"scan_type": "discovery"},
        },
        {
            "name": "service_scan",
            "engine": "nmap",
            "required": True,
            "description": "服务识别",
            "params": {"scan_type": "service"},
        },
        {
            "name": "web_security",
            "engine": "web_full",
            "required": True,
            "description": "Web安全扫描（安全头/CORS/Cookie/信息泄露/目录枚举/技术栈）",
            "params": {},
        },
        {
            "name": "vuln_scan",
            "engine": "nuclei",
            "required": True,
            "description": "Nuclei漏洞扫描（CVE+配置缺陷）",
            "params": {},
        },
        {
            "name": "weak_password",
            "engine": "hydra",
            "required": False,
            "description": "弱口令检测",
            "fallback": "auth_scan",
            "params": {},
        },
    ],
}


def get_pipeline_definition(mode: str) -> list[dict]:
    """Return pipeline stage definitions for a given mode."""
    definition = PIPELINE_DEFINITIONS.get(mode)
    if not definition:
        raise ValueError(f"Unknown pipeline mode: {mode}. Available: {list(PIPELINE_DEFINITIONS.keys())}")
    return definition


# ---------------------------------------------------------------------------
# Pipeline Engine
# ---------------------------------------------------------------------------

class PipelineEngine:
    """Orchestrates multi-stage scan pipelines for a ScanTask."""

    def __init__(self, db: Session, task: ScanTask, redis_client=None):
        self.db = db
        self.task = task
        self.redis = redis_client
        self._alive_hosts: list[str] = []  # Passed between stages
        self._stage_results: list[dict] = []

    def create_stages(self) -> list[PipelineStage]:
        """Create PipelineStage records based on task's scan_types (pipeline mode)."""
        # Derive pipeline mode from scan_types
        mode = self._resolve_mode()
        definition = get_pipeline_definition(mode)

        stages = []
        for idx, stage_def in enumerate(definition):
            stage = PipelineStage(
                task_id=self.task.id,
                order=idx,
                name=stage_def["name"],
                engine=stage_def["engine"],
                config={
                    "required": stage_def["required"],
                    "description": stage_def["description"],
                    "params": stage_def.get("params", {}),
                },
                status="pending",
            )
            self.db.add(stage)
            stages.append(stage)

        self.db.flush()
        return stages

    def _resolve_mode(self) -> str:
        """Resolve pipeline mode from task.scan_types or task_type."""
        if self.task.task_type == "pipeline":
            scan_types = self.task.scan_types if isinstance(self.task.scan_types, list) else []
            # scan_types may contain mode hint like ["discovery"] or ["assessment"]
            for mode in PIPELINE_DEFINITIONS:
                if mode in scan_types:
                    return mode
            # Default to discovery
            return "discovery"
        return "discovery"

    def execute(self) -> dict:
        """Execute all stages sequentially, return aggregated result."""
        stages = (
            self.db.query(PipelineStage)
            .filter(PipelineStage.task_id == self.task.id)
            .order_by(PipelineStage.order)
            .all()
        )

        if not stages:
            logger.warning("No stages found for task %d, creating", self.task.id)
            stages = self.create_stages()
            self.db.commit()

        aggregated = {
            "total_stages": len(stages),
            "completed": 0,
            "failed": 0,
            "skipped": 0,
            "findings": [],
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
        }

        for stage in stages:
            result = self.execute_stage(stage)

            if result["status"] == "completed":
                aggregated["completed"] += 1
                aggregated["findings"].extend(result.get("findings", []))
                # Merge summary
                for key in ("critical", "high", "medium", "low", "info", "total"):
                    aggregated["summary"][key] += result.get("summary", {}).get(key, 0)
            elif result["status"] == "skipped":
                aggregated["skipped"] += 1
            else:
                aggregated["failed"] += 1
                logger.error("Stage %s failed: %s", stage.name, result.get("error"))
                break  # Stop pipeline on stage failure

        return aggregated

    def execute_stage(self, stage: PipelineStage) -> dict:
        """Execute a single pipeline stage."""
        # Check if should skip
        if self._should_skip_stage(stage):
            stage.status = "skipped"
            stage.completed_at = _now()
            self.db.commit()
            logger.info("Stage %s skipped (no input from upstream)", stage.name)
            return {"status": "skipped", "findings": [], "summary": {}}

        stage.status = "running"
        stage.started_at = _now()
        self.db.commit()

        try:
            findings, summary = self._run_engine(stage)
            stage.status = "completed"
            stage.completed_at = _now()
            stage.result_summary = {"findings_count": len(findings), "summary": summary}
            self._store_stage_results(stage, findings)
            self.db.commit()
            return {"status": "completed", "findings": findings, "summary": summary}

        except Exception as e:
            stage.status = "failed"
            stage.completed_at = _now()
            stage.error = str(e)
            self.db.commit()
            logger.exception("Stage %s execution failed", stage.name)
            return {"status": "failed", "error": str(e), "findings": [], "summary": {}}

    def _run_engine(self, stage: PipelineStage) -> tuple[list[dict], dict]:
        """Run the scan engine for this stage, return (findings, summary)."""
        engine_name = stage.engine
        engine_cls = ENGINE_MAP.get(engine_name)

        if engine_cls is None:
            logger.warning("Engine '%s' not registered, skipping stage %s", engine_name, stage.name)
            return [], {}

        engine = engine_cls()

        if not engine.is_available():
            logger.warning("Engine '%s' not available, skipping stage %s", engine_name, stage.name)
            return [], {}

        # Build target string
        targets = self.task.targets if isinstance(self.task.targets, list) else []
        target_ips = [t.get("ip", "") for t in targets if t.get("ip")]

        # Use alive_hosts from upstream if available (for service_scan, vuln_scan)
        if self._alive_hosts and stage.name != "host_discovery":
            scan_targets = ",".join(self._alive_hosts[:256])  # limit target count
        else:
            scan_targets = ",".join(target_ips)

        if not scan_targets:
            logger.info("No targets for stage %s", stage.name)
            return [], {}

        # Get scan type and extra params from stage config
        config = stage.config or {}
        params = config.get("params", {})
        scan_type = params.get("scan_type", "quick")

        # Build kwargs
        kwargs = {}
        if params.get("ports"):
            kwargs["ports"] = params["ports"]
        if params.get("exclude_ports"):
            kwargs["exclude_ports"] = params["exclude_ports"]
        if params.get("templates"):
            kwargs["templates"] = params["templates"]

        result = engine.scan(scan_targets, scan_type, **kwargs)
        findings = result.get("findings", [])
        summary = result.get("summary", {})

        # Extract alive hosts from discovery stage
        if stage.name == "host_discovery":
            self._alive_hosts = list({f.get("host", "") for f in findings if f.get("host")})
            logger.info("Discovery found %d alive hosts", len(self._alive_hosts))

        return findings, summary

    def _store_stage_results(self, stage: PipelineStage, findings: list[dict]):
        """Store individual findings as StageResult records."""
        for finding in findings:
            sr = StageResult(
                stage_id=stage.id,
                target_ip=finding.get("host"),
                target_port=finding.get("port"),
                raw_output=finding.get("evidence") or finding.get("description"),
                parsed_data={
                    k: v for k, v in finding.items()
                    if k not in ("host", "port", "evidence", "description")
                },
                severity=finding.get("severity", "info"),
            )
            self.db.add(sr)

    def _should_skip_stage(self, stage: PipelineStage) -> bool:
        """Skip non-required stages when upstream produced no output."""
        config = stage.config or {}
        if config.get("required", True):
            return False

        # If upstream discovery didn't find hosts, skip optional stages
        if stage.name in ("weak_password",) and not self._alive_hosts:
            return True

        return False
