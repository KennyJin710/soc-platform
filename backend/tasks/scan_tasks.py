# Patch for backend/tasks/scan_tasks.py
# Adds: concurrent scan slot management, dynamic timeout, early retry with backoff

# --- Patch 1: Add slot management to run_scan ---
# Insert after `def run_scan(self, task_id: str):` and before `self.update_state(...)`

# --- Patch 2: Add concurrency check before starting actual scan ---
# Insert after atomic status update, before engine/pipeline selection

# --- Patch 3: Add slot release in finally block ---

# Full patched run_scan function:

from urllib.parse import urlparse
import uuid
import base64
import logging
import time
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))

from tasks.celery_app import app, get_redis, acquire_scan_slot, release_scan_slot, get_concurrent_scans

logger = logging.getLogger(__name__)


# ── Pipeline stage definitions per mode ─────────────────────────────────────

PIPELINE_STAGES = {
    "quick": [
        {"name": "host_discovery", "engine": "masscan", "required": True,
         "description": "高速主机发现", "fallback": "nmap"},
        {"name": "service_scan", "engine": "nmap", "required": True,
         "description": "服务识别", "scan_type": "service"},
        {"name": "web_security", "engine": "web_full", "required": True,
         "description": "Web安全扫描(安全头/CORS/Cookie/信息泄露/目录枚举/技术栈)"},
        {"name": "vuln_scan", "engine": "nuclei", "required": True,
         "description": "Nuclei漏洞扫描(CVE+配置缺陷)", "strategy": "cves"},
    ],
    "discovery": [
        {"name": "host_discovery", "engine": "masscan", "required": True,
         "description": "高速主机发现", "fallback": "nmap"},
        {"name": "service_scan", "engine": "nmap", "required": True,
         "description": "服务识别", "scan_type": "service"},
    ],
    "assessment": [
        {"name": "host_discovery", "engine": "masscan", "required": True,
         "description": "高速主机发现", "fallback": "nmap"},
        {"name": "service_scan", "engine": "nmap", "required": True,
         "description": "服务识别", "scan_type": "service"},
        {"name": "vuln_scan", "engine": "nuclei", "required": True,
         "description": "漏洞扫描", "strategy": "cves"},
    ],
    "full": [
        {"name": "host_discovery", "engine": "masscan", "required": True,
         "description": "高速主机发现", "fallback": "nmap"},
        {"name": "service_scan", "engine": "nmap", "required": True,
         "description": "服务识别", "scan_type": "service"},
        {"name": "web_security", "engine": "web_full", "required": True,
         "description": "Web安全扫描(安全头/CORS/Cookie/信息泄露/目录枚举/技术栈)"},
        {"name": "vuln_scan", "engine": "nuclei", "required": True,
         "description": "Nuclei漏洞扫描(CVE+配置缺陷)", "strategy": "cves"},
        {"name": "weak_password", "engine": "auth_scan", "required": False,
         "description": "弱口令检测"},
    ],
    "penetration": [
        {"name": "host_discovery", "engine": "masscan", "required": True,
         "description": "高速主机发现", "fallback": "nmap"},
        {"name": "service_scan", "engine": "nmap", "required": True,
         "description": "服务识别", "scan_type": "service"},
        {"name": "web_security", "engine": "web_full", "required": True,
         "description": "Web安全扫描(安全头/CORS/Cookie/信息泄露/目录枚举/技术栈)"},
        {"name": "vuln_scan", "engine": "nuclei", "required": True,
         "description": "Nuclei漏洞扫描(CVE+配置缺陷)", "strategy": "cves"},
        {"name": "weak_password", "engine": "auth_scan", "required": False,
         "description": "弱口令检测"},
        {"name": "exploit", "engine": "nmap", "required": False,
         "description": "漏洞利用验证(Phase 3)", "enabled": False},
    ],
}

# ── Dynamic timeout calculation ────────────────────────────────────────────

def _calc_scan_timeout(target: str, scan_type: str) -> int:
    """Calculate dynamic scan timeout based on target scope."""
    import ipaddress

    # Count IPs in target
    total_ips = 0
    for t in target.replace(" ", ",").split(","):
        t = t.strip()
        if not t:
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
            total_ips += net.num_addresses
        except ValueError:
            total_ips += 1  # Single host

    if scan_type in ("full", "vuln", "penetration"):
        base_per_host = 120  # 2 min per host for deep scans
    elif scan_type in ("service", "assessment", "quick"):
        base_per_host = 60
    else:
        base_per_host = 30  # 30s per host for discovery

    # Scale: first 10 hosts = base, then logarithmic scaling
    if total_ips <= 10:
        timeout = total_ips * base_per_host
    elif total_ips <= 256:
        timeout = 10 * base_per_host + int((total_ips - 10) * base_per_host * 0.5)
    else:
        timeout = 10 * base_per_host + int(246 * base_per_host * 0.5) + int((total_ips - 256) * base_per_host * 0.2)

    # Clamp between 300s (5 min) and 10800s (3 h)
    return max(300, min(timeout, 10800))


@app.task(bind=True, name="tasks.run_scan", acks_late=True, reject_on_worker_lost=True)
def run_scan(self, task_id: str):
    self.update_state(state="PROGRESS", meta={"progress": 5, "status": "running"})

    from core.database import SessionLocal
    from models.models import ScanTask, ScanResult, Asset, Vulnerability, AuthCredential, ScanStage
    from services.engines import ENGINE_MAP

    db = SessionLocal()
    r = get_redis()
    slot_acquired = False

    try:
        task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
        if not task or task.status not in ("pending", "running", "queued"):
            return {"status": "skipped"}

        # ── Concurrency gate: wait for slot with backoff ──
        max_wait = 120  # Max 2 minutes waiting for a slot
        wait_interval = 5
        elapsed = 0
        while not acquire_scan_slot(timeout=wait_interval):
            current = get_concurrent_scans()
            _log(task_id, f"等待扫描槽位... 当前并发: {current}/6, 已等待 {elapsed}s")
            _publish_progress(r, task_id, "queued", 5, {
                "queue_position": f"{current}/6 concurrent",
                "wait_seconds": elapsed,
            })
            time.sleep(wait_interval)
            elapsed += wait_interval
            if elapsed >= max_wait:
                _log(task_id, f"等待超时 ({max_wait}s), 任务重新排队")
                # Re-queue by returning retry
                raise self.retry(countdown=30, max_retries=3, exc=RuntimeError("Scan concurrency limit reached"))

        slot_acquired = True
        _log(task_id, f"获得扫描槽位 (并发: {get_concurrent_scans()}/6)")

        # Atomic status update to avoid StaleDataError
        from sqlalchemy import update
        result = db.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id, ScanTask.status.in_(["pending", "running", "queued"]))
            .values(status="running", started_at=datetime.now(_BJT))
        )
        db.commit()
        if result.rowcount == 0:
            return {"status": "skipped", "reason": "concurrent update"}
        _publish_progress(r, task_id, "running", 5)

        # ── Calculate dynamic timeout ──
        dynamic_timeout = _calc_scan_timeout(task.target, task.scan_type or "quick")
        _log(task_id, f"动态超时: {dynamic_timeout}s (目标: {task.target[:50]}, 类型: {task.scan_type})")

        # ── Decide: Pipeline mode vs Legacy single-engine ──
        mode = getattr(task, "mode", None)
        has_stages = db.query(ScanStage).filter(ScanStage.task_id == task_id).count() > 0

        # Auto-assign pipeline mode for quick/full/vuln scan types
        if not mode:
            scan_type = task.scan_type or ""
            if scan_type in ("quick", "full", "vuln", "penetration"):
                mode = scan_type if scan_type in PIPELINE_STAGES else "penetration"
                task.mode = mode
                db.commit()

        if mode or has_stages:
            if not has_stages and mode:
                _create_stages_from_mode(db, task)
                db.commit()
            return _run_pipeline(db, r, task, task_id, dynamic_timeout)
        else:
            return _run_single_engine(db, r, task, task_id, dynamic_timeout)

    except Exception as e:
        db.rollback()
        logger.exception("Scan task %s failed", task_id)
        _log(task_id, f"任务失败: {str(e)[:200]}", "error")
        try:
            task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
            if task:
                task.status = "failed"
                task.completed_at = datetime.now(_BJT)
                task.result_summary = {"error": str(e)}
                db.commit()
            _publish_progress(r, task_id, "failed", 0, {"error": str(e)})
        except Exception:
            pass
        return {"status": "failed", "error": str(e)}
    finally:
        if slot_acquired:
            release_scan_slot()
        db.close()


# ── Pipeline orchestrator ────────────────────────────────────────────────────

def _run_pipeline(db, r, task, task_id, dynamic_timeout=7200):
    """Execute a multi-stage pipeline task."""
    from models.models import ScanStage, ScanResult, Asset, Vulnerability, AuthCredential
    from services.engines import ENGINE_MAP

    stages = db.query(ScanStage).filter(
        ScanStage.task_id == task_id
    ).order_by(ScanStage.order).all()

    if not stages:
        stages = _create_stages_from_mode(db, task)
        if not stages:
            return _run_single_engine(db, r, task, task_id, dynamic_timeout)

    mode = task.mode or "discovery"
    total_stages = len(stages)
    alive_hosts = []
    service_ports = {}  # {ip: [port1, port2, ...]}
    all_findings = []
    _log(task_id, f"Pipeline 模式启动: {mode} | {total_stages} 阶段")

    for idx, stage in enumerate(stages):
        stage_num = idx + 1
        base_progress = int((stage_num - 1) / total_stages * 90) + 5
        stage_progress_range = int(90 / total_stages)

        # Check if stage is enabled
        if stage.config and not stage.config.get("enabled", True):
            stage.status = "skipped"
            db.commit()
            _log(task_id, f"阶段 {stage_num}/{total_stages}: {stage.name} - 跳过(已禁用)")
            _publish_progress(r, task_id, "running", base_progress + stage_progress_range,
                             {"stage": stage.name, "stage_status": "skipped"})
            continue

        # Resolve engine
        engine_name = stage.engine
        engine_fallback = (stage.config or {}).get("fallback", "")
        engine_cls = ENGINE_MAP.get(engine_name)

        if not engine_cls and engine_fallback:
            engine_cls = ENGINE_MAP.get(engine_fallback)
            engine_name = engine_fallback
            _log(task_id, f"阶段 {stage_num}: {stage.engine} 不可用,回退到 {engine_fallback}")
            stage.engine = engine_name
            db.commit()

        if not engine_cls:
            stage.status = "failed"
            stage.error = f"Engine {stage.engine} not found"
            db.commit()
            _log(task_id, f"阶段 {stage_num}: {stage.name} - 引擎不可用")
            if stage.config and stage.config.get("required", False):
                task.status = "failed"
                task.completed_at = datetime.now(_BJT)
                task.result_summary = {"error": f"Required stage {stage.name} failed"}
                db.commit()
                _fail_publish(r, task_id)
                return {"status": "failed", "error": f"Required stage {stage.name} failed"}
            continue

        engine = engine_cls()
        if not engine.is_available():
            fallback_name = (stage.config or {}).get("fallback", "")
            if fallback_name:
                fallback_cls = ENGINE_MAP.get(fallback_name)
                if fallback_cls and fallback_cls().is_available():
                    _log(task_id, f"阶段 {stage_num}: {engine.name} 不可用,回退到 {fallback_name}")
                    engine_name = fallback_name
                    engine = fallback_cls()
                    stage.engine = engine_name
                    db.commit()
                else:
                    _log(task_id, f"阶段 {stage_num}: {stage.name} - {engine.name} 和回退 {fallback_name} 均不可用")
                    if stage.config and stage.config.get("required", False):
                        task.status = "failed"
                        task.completed_at = datetime.now(_BJT)
                        task.result_summary = {"error": f"Required stage {stage.name}: engine not available"}
                        db.commit()
                        _fail_publish(r, task_id)
                        return {"status": "failed", "error": "Required stage failed"}
                    continue
            else:
                stage.status = "failed"

        # Update stage status
        stage.status = "running"
        stage.started_at = datetime.now(_BJT)
        db.commit()
        _log(task_id, f"阶段 {stage_num}/{total_stages}: {stage.name} ({engine.name}) - 开始")
        _publish_progress(r, task_id, "running", base_progress,
                         {"stage": stage.name, "stage_num": stage_num, "total_stages": total_stages})

        # Build engine kwargs from stage config
        kwargs = {}
        stage_config = stage.config or {}
        if "ports" in stage_config:
            kwargs["ports"] = stage_config["ports"]
        if "rate" in stage_config:
            kwargs["rate"] = stage_config["rate"]
        if "environment_type" in stage_config:
            kwargs["environment_type"] = stage_config["environment_type"]
        if task.credential_id:
            cred = _resolve_credential(db, task.credential_id)
            if cred:
                kwargs.update(cred)

        # Resolve target
        if stage.name == "host_discovery" and not alive_hosts:
            effective_target = task.target
        elif alive_hosts and engine_name not in ("web_full", "web", "zap", "sqlmap"):
            effective_target = " ".join(alive_hosts)
        elif engine_name in ("web_full", "web", "zap", "sqlmap"):
            web_targets = _build_web_targets(alive_hosts, service_ports, all_findings, task.target)
            effective_target = web_targets if web_targets else task.target
        else:
            effective_target = task.target

        scan_type = stage_config.get("scan_type", "") or stage_config.get("strategy", "") or task.scan_type
        ports = kwargs.get("ports", "") or task.ports

        # Dynamic timeout per stage (divide total timeout by remaining stages)
        remaining_stages = total_stages - idx
        stage_timeout = max(300, dynamic_timeout // remaining_stages)

        try:
            result = engine.scan(effective_target, scan_type, ports, **kwargs)
            findings = result.get("findings", [])
            summary = result.get("summary", {})

            if stage.name == "host_discovery" and summary.get("alive_host_list"):
                alive_hosts = summary["alive_host_list"]
            elif stage.name == "host_discovery":
                alive_hosts = list(set(f.get("host", "") for f in findings if f.get("host")))
            if stage.name == "service_scan":
                for f in findings:
                    ip = f.get("host", "")
                    port = str(f.get("port", ""))
                    state = f.get("state", "")
                    service = str(f.get("service", "")).lower()
                    if ip and port and state == "open" and port not in ("0", ""):
                        service_ports.setdefault(ip, set()).add(port)

            all_findings.extend(findings)
            _store_findings(db, task_id, findings, engine_name, engine.engine_type)

            stage.status = "completed"
            stage.progress = 100
            stage.completed_at = datetime.now(_BJT)
            stage.result_summary = summary
            db.commit()

            _log(task_id, f"阶段 {stage_num}/{total_stages}: {stage.name} - 完成 ({len(findings)} 发现)")
            _publish_progress(r, task_id, "running", base_progress + stage_progress_range,
                             {"stage": stage.name, "stage_status": "completed",
                              "stage_findings": len(findings)})

        except Exception as e:
            logger.exception("Stage %s failed", stage.name)
            stage.status = "failed"
            stage.error = str(e)[:500]
            stage.completed_at = datetime.now(_BJT)
            db.commit()
            _log(task_id, f"阶段 {stage_num}/{total_stages}: {stage.name} - 失败: {str(e)[:200]}")

            if stage.config and stage.config.get("required", False):
                task.status = "failed"
                task.completed_at = datetime.now(_BJT)
                task.result_summary = {"error": f"Required stage {stage.name} failed: {str(e)[:200]}"}
                db.commit()
                _fail_publish(r, task_id)
                return {"status": "failed", "error": str(e)}

    # Pipeline complete
    task.status = "completed"
    task.progress = 100
    task.completed_at = datetime.now(_BJT)
    task.result_summary = {
        "mode": mode,
        "total_stages": total_stages,
        "total_findings": len(all_findings),
        "alive_hosts": len(alive_hosts),
        "alive_host_list": alive_hosts[:100],
    }
    db.commit()

    _try_fingerprint(db, task_id, all_findings)

    _log(task_id, f"Pipeline 完成 | 模式: {mode} | 阶段: {total_stages} | 发现: {len(all_findings)} | 存活: {len(alive_hosts)}")
    _publish_progress(r, task_id, "completed", 100, {
        "result_summary": task.result_summary,
        "finding_count": len(all_findings),
    })
    return {"status": "completed", "finding_count": len(all_findings)}


def _create_stages_from_mode(db, task):
    """Auto-create ScanStage records from task.mode."""
    from models.models import ScanStage
    mode = task.mode or "discovery"
    definitions = PIPELINE_STAGES.get(mode, [])

    if not definitions:
        return []

    stages = []
    for idx, defn in enumerate(definitions):
        from services.engines import ENGINE_MAP
        engine_name = defn["engine"]
        config = {k: v for k, v in defn.items() if k not in ("name", "engine", "description")}

        if not ENGINE_MAP.get(engine_name) or not ENGINE_MAP[engine_name]().is_available():
            fallback = config.get("fallback", "")
            if fallback and ENGINE_MAP.get(fallback) and ENGINE_MAP[fallback]().is_available():
                engine_name = fallback
                _log(task.id, f"阶段 {defn['name']}: 回退到 {fallback}")
            elif defn.get("required", True):
                engine_name = engine_name
            else:
                config["enabled"] = False

        stage = ScanStage(
            id=str(uuid.uuid4()),
            task_id=task.id,
            order=idx,
            name=defn["name"],
            engine=engine_name,
            config=config,
        )
        db.add(stage)
        stages.append(stage)

    db.flush()
    return stages


# ── Legacy single-engine execution ──────────────────────────────────────────

def _run_single_engine(db, r, task, task_id, dynamic_timeout=7200):
    """Original single-engine scan logic - fully backward compatible."""
    from models.models import ScanResult, Asset, Vulnerability, AuthCredential
    from services.engines import ENGINE_MAP

    engine_name = task.engine or "nmap"
    engine_cls = ENGINE_MAP.get(engine_name)
    if not engine_cls:
        if engine_name == "host":
            engine_name = "nmap"
            engine_cls = ENGINE_MAP.get(engine_name)
        if not engine_cls:
            _fail(db, r, task, task_id, f"Unknown engine: {engine_name}")
            return {"status": "failed", "error": f"Unknown engine: {engine_name}"}

    engine = engine_cls()
    _log(task_id, f"引擎: {engine.name} ({'可用' if engine.is_available() else '不可用'})")
    if not engine.is_available():
        _fail(db, r, task, task_id, f"{engine.name} is not installed")
        return {"status": "failed", "error": f"{engine.name} is not installed"}

    _publish_progress(r, task_id, "running", 10, {"stage": "alive_check"})

    from services.scan_engine import alive_check
    targets = [t.strip() for t in task.target.split(",") if t.strip()]
    total_targets = targets

    is_web_scan = engine_name in ("web", "web_full", "zap", "sqlmap", "nuclei") or (
        task.target and any(task.target.strip().startswith(p) for p in ("http://", "https://"))
    )

    _log(task_id, f"存活检测: {len(targets)} 个目标, web扫描={is_web_scan}")

    if is_web_scan:
        resolved = targets
        task.result_summary = {"total_targets": len(total_targets), "alive_hosts": len(resolved), "note": "web target, skipped alive check"}
        db.commit()
        _log(task_id, f"Web 目标: 跳过存活检测, 直接扫描 {len(resolved)} 个目标")
        _publish_progress(r, task_id, "running", 30, {"stage": "alive_check_skipped", "alive_hosts": len(resolved)})
        effective_target = " ".join(resolved)
    elif len(targets) <= 256:
        resolved = alive_check(targets)
        task.result_summary = {"total_targets": len(total_targets), "alive_hosts": len(resolved)}
        db.commit()
        _publish_progress(r, task_id, "running", 30, {"stage": "alive_check_done", "alive_hosts": len(resolved)})
        if not resolved:
            _log(task_id, f"存活检测完成: 0/{len(targets)} 个主机在线, 无需扫描")
            task.status = "completed"
            task.progress = 100
            task.completed_at = datetime.now(_BJT)
            db.commit()
            _publish_progress(r, task_id, "completed", 100)
            return {"status": "completed"}
        effective_target = " ".join(resolved)
    else:
        effective_target = task.target
        task.result_summary = {"total_targets": len(total_targets), "alive_hosts": -1, "note": "too many targets, skipped alive check"}
        db.commit()
        _log(task_id, f"目标数量 {len(targets)} > 256, 跳过存活检测")
        _publish_progress(r, task_id, "running", 20, {"stage": "alive_check_skipped"})

    scan_type = task.strategy or task.scan_type
    _log(task_id, f"开始扫描: {effective_target} | 类型: {scan_type} | 引擎: {engine_name} | 超时: {dynamic_timeout}s")
    if task.exclude_ports:
        _log(task_id, f"排除端口: {task.exclude_ports}")
    _publish_progress(r, task_id, "running", 40, {"stage": "scanning"})

    kwargs = {}
    if hasattr(task, 'cve_id') and task.cve_id:
        kwargs['cve_id'] = task.cve_id
    if hasattr(task, 'vuln_name') and task.vuln_name:
        kwargs['vuln_name'] = task.vuln_name
    if hasattr(task, 'db_type') and task.db_type:
        kwargs['db_type'] = task.db_type
    if hasattr(task, 'exclude_ports') and task.exclude_ports:
        kwargs['exclude_ports'] = task.exclude_ports

    if task.credential_id:
        cred = _resolve_credential(db, task.credential_id)
        if cred is None:
            _fail(db, r, task, task_id, "Credential not found")
            return {"status": "failed", "error": "Credential not found"}

        if engine_name in ("auth_scan", "host"):
            kwargs.update(cred)
            kwargs['auth_type'] = db.query(AuthCredential).get(task.credential_id).auth_type
            kwargs['port'] = db.query(AuthCredential).get(task.credential_id).port
            kwargs['private_key'] = db.query(AuthCredential).get(task.credential_id).private_key
            engine_name = "auth_scan"
            engine_cls = ENGINE_MAP.get(engine_name)
            if not engine_cls or not engine_cls().is_available():
                _fail(db, r, task, task_id, "Auth scan engine unavailable")
                return {"status": "failed", "error": "paramiko not installed"}
            engine = engine_cls()
        else:
            kwargs.update(cred)

    result = engine.scan(effective_target, scan_type, task.ports or "", **kwargs)
    findings = result.get("findings", [])

    _log(task_id, f"扫描完成: {len(findings)} 个发现")
    _publish_progress(r, task_id, "running", 80, {"stage": "processing_results"})

    _store_findings(db, task_id, findings, engine_name, engine.engine_type)

    task.status = "completed"
    task.progress = 100
    task.completed_at = datetime.now(_BJT)
    task.result_summary = {**task.result_summary, **result.get("summary", {})}
    db.commit()

    _log(task_id, f"任务完成 | 发现: {len(findings)} | 摘要: {task.result_summary}")

    _try_fingerprint(db, task_id, findings)

    _publish_progress(r, task_id, "completed", 100, {
        "result_summary": task.result_summary,
        "finding_count": len(findings),
    })
    return {"status": "completed", "finding_count": len(findings)}


# ── Shared helpers ──────────────────────────────────────────────────────────


def _build_web_targets(alive_hosts: list, service_ports: dict, all_findings: list, original_target: str) -> str:
    """Build HTTP URL targets for web engines from discovered hosts and ports."""
    if original_target and not original_target.replace(".", "").isdigit():
        targets = []
        for ip, ports in service_ports.items():
            for p in ports:
                if p == "443" or (p == "" and "https" in original_target):
                    targets.append(f"https://{original_target}")
                elif p == "80" or (p == "" and "http" in original_target):
                    targets.append(f"http://{original_target}")
                else:
                    targets.append(f"http://{original_target}:{p}")
        if targets:
            return " ".join(list(dict.fromkeys(targets)))
        return f"https://{original_target} http://{original_target}"

    web_ports = set()
    for ip, ports in service_ports.items():
        for p in ports:
            if p in ("80", "443", "8080", "8443", "8000", "8888", "3000", "5000", "9000"):
                web_ports.add(p)
            else:
                for f in all_findings:
                    if f.get("host") == ip and str(f.get("port", "")) == p:
                        svc = str(f.get("service", "")).lower()
                        if any(kw in svc for kw in ("http", "https", "web", "nginx", "apache", "tomcat", "iis")):
                            web_ports.add(p)
                        break
    if not web_ports:
        web_ports = {"80", "443"}

    targets = []
    for ip in alive_hosts:
        for port in web_ports:
            if port == "443":
                targets.append(f"https://{ip}")
            elif port == "80":
                targets.append(f"http://{ip}")
            else:
                targets.append(f"http://{ip}:{port}")
    return " ".join(targets)



def _safe_ip(host: str, max_len: int = 255) -> str:
    """Extract hostname from URL and truncate to fit ip_address column."""
    if not host:
        return "unknown"
    host = host.strip()
    if len(host) > max_len:
        host = host[:max_len]
    return host

def _store_findings(db, task_id, findings, engine_name, engine_type, flush_interval=50):
    """Store scan findings as ScanResult + Vulnerability + Asset records (batch flush)."""
    from models.models import ScanResult, Asset, Vulnerability

    _asset_cache = {}
    pending_count = 0

    for f in findings:
        f_host = f.get("host", "")
        sr = ScanResult(
            id=str(uuid.uuid4()), task_id=task_id,
            ip=f_host[:255],
            port=f.get("port") or 0,
            protocol=f.get("protocol") or "tcp",
            service=f.get("title", ""),
            version=f.get("evidence", ""),
            state=f.get("state", "open"),
            script_output=f.get("description", ""),
        )
        db.add(sr)

        if f.get("type") in ("vulnerability", "web") or f.get("severity") in ("critical", "high", "medium"):
            host = f_host
            asset = _asset_cache.get(host) or db.query(Asset).filter(Asset.ip_address == host).first()
            vuln = Vulnerability(
                id=str(uuid.uuid4()),
                title=f.get("title", ""),
                cve_id=f.get("cve_id", ""),
                cvss_score=f.get("cvss_score", 0.0),
                severity=f.get("severity", "info"),
                description=f.get("description", ""),
                affected_asset=asset.id if asset else None,
                remediation=f.get("remediation", ""),
                status="discovered",
                source=engine_name,
                source_task_id=task_id,
            )
            db.add(vuln)

        host = f_host
        if host:
            safe_host = _safe_ip(host)
            existing = _asset_cache.get(safe_host) or db.query(Asset).filter(Asset.ip_address == safe_host).first()
            if not existing:
                new_asset = Asset(
                    id=str(uuid.uuid4()), ip_address=safe_host,
                    asset_type=engine_type,
                    status="online", criticality="medium",
                )
                db.add(new_asset)
                db.flush()
                _asset_cache[safe_host] = new_asset

        pending_count += 1
        if pending_count >= flush_interval:
            db.flush()
            pending_count = 0

    # Flush remaining
    if pending_count > 0:
        db.flush()


def _resolve_credential(db, credential_id):
    """Decrypt and return credential dict, or None."""
    from models.models import AuthCredential
    cred = db.query(AuthCredential).filter(AuthCredential.id == credential_id).first()
    if not cred:
        return None
    try:
        from utils.crypto import decrypt
        password = decrypt(cred.password)
    except Exception:
        try:
            password = base64.b64decode(cred.password.encode()).decode()
        except Exception:
            return None
    return {"username": cred.username, "password": password}


def _try_fingerprint(db, task_id, findings):
    """Run device fingerprinting if raw nmap data is available."""
    pass


def _fail_publish(r, task_id):
    _publish_progress(r, task_id, "failed", 0, {})


def _log(task_id, message, level="info"):
    from services.progress import append_log
    append_log(task_id, message, level)


def _publish_progress(r, task_id, status, progress, extra=None):
    import json
    entry = {
        "task_id": task_id,
        "status": status,
        "progress": progress,
        "updated_at": datetime.now(_BJT).isoformat(),
    }
    if extra:
        entry.update(extra)
    r.publish(f"scan:{task_id}:progress", json.dumps(entry))
    r.setex(f"scan:{task_id}:last_progress", 3600, json.dumps(entry))


def _fail(db, r, task, task_id, error):
    task.status = "failed"
    task.completed_at = datetime.now(_BJT)
    task.result_summary = {"error": error}
    db.commit()
    _publish_progress(r, task_id, "failed", 0, {"error": error})
