import uuid
import logging
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from croniter import croniter

from tasks.celery_app import app

logger = logging.getLogger(__name__)


@app.task(name="tasks.execute_scheduled_scan")
def execute_scheduled_scan(schedule_id: str):
    from core.database import SessionLocal
    from models.models import CronSchedule, ScanTask, ScanTemplate

    db = SessionLocal()
    try:
        schedule = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
        if not schedule or not schedule.enabled:
            return

        name = f"[Scheduled] {schedule.name}"
        target = schedule.target
        engine_val = schedule.engine
        scan_type = schedule.scan_type
        ports = ""
        strategy = ""

        if schedule.scan_template_id:
            tpl = db.query(ScanTemplate).filter(ScanTemplate.id == schedule.scan_template_id).first()
            if tpl:
                engine_val = tpl.engine or engine_val
                scan_type = tpl.scan_type or scan_type
                ports = tpl.ports or ""
                strategy = tpl.strategy or ""

        task = ScanTask(
            id=str(uuid.uuid4()), name=name, target=target,
            scan_type=scan_type, ports=ports, strategy=strategy,
            engine=engine_val, created_by=schedule.created_by,
            schedule=schedule.cron_expr,
        )
        db.add(task)
        db.commit()

        schedule.last_run_at = datetime.now(_BJT)
        cron = croniter(schedule.cron_expr, datetime.now(_BJT))
        schedule.next_run_at = cron.get_next(datetime)
        db.commit()

        from tasks.scan_tasks import run_scan
        run_scan.delay(task.id)
    except Exception as e:
        logger.error("Error executing scheduled scan %s: %s", schedule_id, e)
    finally:
        db.close()


@app.task(name="tasks.idc_quick_patrol")
def idc_quick_patrol():
    """每日 02:00 IDC 快速巡检 — 扫描所有 PRD 资产"""
    from core.database import SessionLocal
    from models.models import Asset, ScanTask

    db = SessionLocal()
    try:
        targets = db.query(Asset).filter(Asset.location.ilike("%PRD%")).all()
        if not targets:
            return
        task = ScanTask(
            id=str(uuid.uuid4()), name="[Daily] IDC Quick Patrol",
            target=",".join(a.ip_address for a in targets),
            scan_type="quick", engine="nmap", status="pending",
            created_by="system",
        )
        db.add(task)
        db.commit()
        from tasks.scan_tasks import run_scan
        run_scan.delay(task.id)
    except Exception as e:
        logger.error("IDC quick patrol error: %s", e)
    finally:
        db.close()


@app.task(name="tasks.idc_full_scan")
def idc_full_scan():
    """每周一 03:00 IDC 全量扫描"""
    from core.database import SessionLocal
    from models.models import Asset, ScanTask

    db = SessionLocal()
    try:
        targets = db.query(Asset).filter(
            Asset.location.ilike("%IDC%") | Asset.location.ilike("%机房%")
        ).all()
        if not targets:
            return
        task = ScanTask(
            id=str(uuid.uuid4()), name="[Weekly] IDC Full Scan",
            target=",".join(a.ip_address for a in targets),
            scan_type="full", engine="nmap", status="pending",
            created_by="system",
        )
        db.add(task)
        db.commit()
        from tasks.scan_tasks import run_scan
        run_scan.delay(task.id)
    except Exception as e:
        logger.error("IDC full scan error: %s", e)
    finally:
        db.close()


@app.task(name="tasks.store_full_patrol")
def store_full_patrol():
    """每月 1 号门店全量巡检"""
    from core.database import SessionLocal
    from models.models import Asset, ScanTask

    db = SessionLocal()
    try:
        targets = db.query(Asset).filter(
            Asset.asset_type == "store"
        ).all()
        if not targets:
            return
        task = ScanTask(
            id=str(uuid.uuid4()), name="[Monthly] Store Full Patrol",
            target=",".join(a.ip_address for a in targets),
            scan_type="full", engine="nmap", status="pending",
            created_by="system",
        )
        db.add(task)
        db.commit()
        from tasks.scan_tasks import run_scan
        run_scan.delay(task.id)
    except Exception as e:
        logger.error("Store full patrol error: %s", e)
    finally:
        db.close()


@app.task(name="tasks.sla_check")
def sla_check():
    from core.database import SessionLocal
    from services.sla_checker import check_sla_breaches

    db = SessionLocal()
    try:
        check_sla_breaches(db)
    except Exception as e:
        logger.error("SLA check error: %s", e)
    finally:
        db.close()


@app.task(name="tasks.zombie_reaper")
def zombie_reaper():
    """每日 01:00 清理运行超过 24 小时的僵尸任务"""
    from core.database import SessionLocal
    from models.models import ScanTask

    db = SessionLocal()
    try:
        now = datetime.now(_BJT)
        zombies = db.query(ScanTask).filter(
            ScanTask.status == "running",
            ScanTask.started_at.isnot(None),
        ).all()
        for z in zombies:
            started = z.started_at.replace(tzinfo=timezone.utc) if z.started_at.tzinfo is None else z.started_at
            if now - started > timedelta(hours=24):
                z.status = "failed"
                z.result_summary = {"error": "Task timeout (24h)"}
                z.completed_at = now
        if zombies:
            db.commit()
            logger.info("Reaped %d zombie tasks", len(zombies))
    except Exception as e:
        logger.error("Zombie reaper error: %s", e)
    finally:
        db.close()


BEAT_SCHEDULE = {
    "idc-quick-patrol": {
        "task": "tasks.idc_quick_patrol",
        "schedule": 60 * 60 * 2,
    },
    "idc-full-scan": {
        "task": "tasks.idc_full_scan",
        "schedule": 60 * 60 * 24 * 7,
    },
    "store-full-patrol": {
        "task": "tasks.store_full_patrol",
        "schedule": 60 * 60 * 24 * 30,
    },
    "sla-hourly-check": {
        "task": "tasks.sla_check",
        "schedule": 60 * 60,
    },
    "zombie-daily-reaper": {
        "task": "tasks.zombie_reaper",
        "schedule": 60 * 60 * 24,
    },
}
