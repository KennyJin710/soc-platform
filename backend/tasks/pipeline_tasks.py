"""Celery tasks for pipeline execution."""

import logging
from datetime import datetime, timezone, timedelta

from celery.utils.log import get_task_logger
from sqlalchemy.orm import Session

from tasks.celery_app import app
from core.database import SessionLocal
from models.scan import ScanTask

logger = get_task_logger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


@app.task(bind=True, name="tasks.run_pipeline", acks_late=True, track_started=True)
def run_pipeline(self, task_id: int):
    """Celery async task — execute a pipeline scan."""
    db: Session = SessionLocal()
    try:
        task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
        if not task:
            logger.error("ScanTask %d not found", task_id)
            return {"error": f"ScanTask {task_id} not found"}

        task.status = "running"
        task.started_at = _now()
        db.commit()

        from services.pipeline import PipelineEngine

        engine = PipelineEngine(db, task)
        result = engine.execute()

        task.status = "completed"
        task.completed_at = _now()
        task.duration_seconds = int((task.completed_at - task.started_at).total_seconds()) if task.started_at else 0
        task.result_summary = result
        task.progress = 100
        db.commit()

        logger.info("Pipeline completed for task %d: %s", task_id, result.get("summary"))
        return {"task_id": task_id, "status": "completed", "summary": result.get("summary")}

    except Exception as exc:
        logger.exception("Pipeline failed for task %d", task_id)
        task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
        if task:
            task.status = "failed"
            task.completed_at = _now()
            task.error_message = str(exc)
            task.duration_seconds = int((task.completed_at - task.started_at).total_seconds()) if task.started_at else 0
            db.commit()
        raise

    finally:
        db.close()
