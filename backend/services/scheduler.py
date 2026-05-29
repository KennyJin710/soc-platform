import logging
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from croniter import croniter

from celery.schedules import crontab
from core.database import SessionLocal
from models.models import CronSchedule, ScanTask
from tasks.celery_app import app

logger = logging.getLogger(__name__)


class SchedulerService:
    def __init__(self):
        self._started = False

    def start(self):
        self.reload()
        from tasks.scheduler_tasks import zombie_reaper, sla_check
        app.conf.beat_schedule["sla_check"] = {
            "task": "tasks.sla_check",
            "schedule": 3600.0,
        }
        app.conf.beat_schedule["zombie_reaper"] = {
            "task": "tasks.zombie_reaper",
            "schedule": 300.0,
        }
        self._started = True

    def stop(self):
        self._started = False

    def reload(self):
        db = SessionLocal()
        try:
            schedules = db.query(CronSchedule).filter(CronSchedule.enabled == True).all()
            for s in schedules:
                try:
                    parts = self._parse_cron(s.cron_expr)
                    app.conf.beat_schedule[f"scheduled_{s.id}"] = {
                        "task": "tasks.execute_scheduled_scan",
                        "schedule": crontab(*parts),
                        "args": [s.id],
                    }
                    if not s.next_run_at:
                        cron = croniter(s.cron_expr, datetime.now(_BJT))
                        s.next_run_at = cron.get_next(datetime)
                        db.commit()
                except Exception as e:
                    logger.error("Error registering schedule %s: %s", s.id, e)
            registered = {f"scheduled_{s.id}" for s in schedules}
            for key in list(app.conf.beat_schedule.keys()):
                if key.startswith("scheduled_") and key not in registered:
                    del app.conf.beat_schedule[key]
        finally:
            db.close()

    @staticmethod
    def _parse_cron(expr: str) -> list:
        parts = expr.strip().split()
        if len(parts) != 5:
            raise ValueError(f"Invalid cron expression: {expr}")
        minute, hour, day_of_month, month_of_year, day_of_week = parts
        return [minute, hour, day_of_month, month_of_year, day_of_week]

    def execute_schedule(self, schedule_id: str):
        from tasks.scheduler_tasks import execute_scheduled_scan
        execute_scheduled_scan.delay(schedule_id)


scheduler = SchedulerService()
