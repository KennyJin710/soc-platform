"""工单管理路由 — 工单 CRUD、状态流转、指派、备注"""

import json
import uuid
from datetime import datetime, date, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import func

from core.database import get_db
from core.rbac import require_role
from core.audit import add_audit_log
from models.models import User, Vulnerability, WorkOrder, WorkOrderLog

router = APIRouter(tags=["workorders"])

VALID_STATUSES = {"pending", "in_progress", "resolved", "closed"}
VALID_TRANSITIONS = {
    "pending": {"in_progress", "closed"},
    "in_progress": {"resolved", "pending", "closed"},
    "resolved": {"closed", "in_progress"},
    "closed": {"in_progress"},
}


class WorkOrderCreate(BaseModel):
    vuln_id: str = ""
    title: str = ""
    priority: str = "medium"
    assignee: str = ""
    description: str = ""


class WorkOrderUpdate(BaseModel):
    priority: Optional[str] = None
    deadline: Optional[str] = None
    internal_notes: Optional[str] = None


class StatusUpdate(BaseModel):
    status: str
    comment: str = ""


class AssignUpdate(BaseModel):
    assigned_to: str


class NoteAdd(BaseModel):
    note: str


def _generate_order_no(db: Session) -> str:
    today_str = date.today().strftime("%Y%m%d")
    prefix = f"VULN-{today_str}-"
    last = db.query(WorkOrder).filter(WorkOrder.order_no.startswith(prefix)).order_by(WorkOrder.order_no.desc()).first()
    seq = 1
    if last:
        seq = int(last.order_no[-3:]) + 1
    return f"{prefix}{seq:03d}"


def _order_to_dict(o: WorkOrder) -> dict:
    return {
        "id": o.id, "order_no": o.order_no, "vuln_id": o.vuln_id,
        "title": o.title, "description": o.description, "affected_asset": o.affected_asset,
        "severity": o.severity, "priority": o.priority, "status": o.status,
        "assigned_to": o.assigned_to,
        "deadline": o.deadline.isoformat() if o.deadline else None,
        "internal_notes": o.internal_notes, "created_by": o.created_by,
        "created_at": o.created_at.isoformat() if o.created_at else None,
        "updated_at": o.updated_at.isoformat() if o.updated_at else None,
        "closed_at": o.closed_at.isoformat() if o.closed_at else None,
    }


def _add_log(db: Session, order_id: str, action: str, detail: dict, operator: str):
    log = WorkOrderLog(
        id=str(uuid.uuid4()), order_id=order_id, action=action,
        detail=json.dumps(detail, ensure_ascii=False), operator=operator,
    )
    db.add(log)


@router.get("")
def list_workorders(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None, vuln_id: Optional[str] = None,
    priority: Optional[str] = None, db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    q = db.query(WorkOrder)
    if status:
        q = q.filter(WorkOrder.status == status)
    if vuln_id:
        q = q.filter(WorkOrder.vuln_id == vuln_id)
    if priority:
        q = q.filter(WorkOrder.priority == priority)
    total = q.count()
    items = q.order_by(WorkOrder.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_order_to_dict(o) for o in items], "total": total, "page": page, "page_size": page_size}


@router.get("/stats")
def workorder_stats(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    stat = db.query(WorkOrder.status, func.count(WorkOrder.id)).group_by(WorkOrder.status).all()
    now = datetime.now(_BJT)
    overdue = db.query(WorkOrder).filter(
        WorkOrder.status.in_(["pending", "in_progress"]),
        WorkOrder.deadline != None,
        WorkOrder.deadline < now,
    ).count()
    by_status = {r[0]: r[1] for r in stat}
    return {
        "total": sum(by_status.values()),
        "pending": by_status.get("pending", 0),
        "in_progress": by_status.get("in_progress", 0),
        "completed": by_status.get("resolved", 0) + by_status.get("closed", 0),
        "overdue": overdue,
        "by_status": by_status,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_workorder(
    req: WorkOrderCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    vuln = None
    if req.vuln_id:
        vuln = db.query(Vulnerability).filter(Vulnerability.id == req.vuln_id).first()
        if not vuln:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
    order_no = _generate_order_no(db)
    wo = WorkOrder(
        id=str(uuid.uuid4()), order_no=order_no, vuln_id=req.vuln_id or None,
        title=req.title or (vuln.title if vuln else ""),
        description=req.description or (vuln.description if vuln else ""),
        affected_asset=(vuln.affected_asset or "") if vuln else "",
        severity=vuln.severity if vuln else req.priority,
        deadline=vuln.sla_deadline if vuln else None, created_by=current_user.id,
    )
    db.add(wo)
    _add_log(db, wo.id, "create", {"title": wo.title}, current_user.id)
    db.commit()
    db.refresh(wo)
    add_audit_log(db, current_user.username, "create", "work_order", wo.id, ip_address=request.client.host)
    return _order_to_dict(wo)


@router.get("/{order_id}")
def get_workorder(order_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    return _order_to_dict(wo)


@router.put("/{order_id}")
def update_workorder(
    order_id: str, req: WorkOrderUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    data = req.model_dump(exclude_unset=True)
    if "deadline" in data and data["deadline"]:
        data["deadline"] = datetime.fromisoformat(data["deadline"])
    changes = {}
    for k, v in data.items():
        if v != getattr(wo, k):
            changes[k] = {"old": getattr(wo, k), "new": v}
        setattr(wo, k, v)
    if changes:
        _add_log(db, wo.id, "update_priority" if "priority" in changes else "update", changes, current_user.id)
    db.commit()
    db.refresh(wo)
    add_audit_log(db, current_user.username, "update", "work_order", wo.id, detail=changes, ip_address=request.client.host)
    return _order_to_dict(wo)


@router.patch("/{order_id}/status")
def update_workorder_status(
    order_id: str, req: StatusUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    if req.status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status: {req.status}")
    allowed = VALID_TRANSITIONS.get(wo.status, set())
    if req.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid transition: {wo.status} -> {req.status}")
    old_status = wo.status
    wo.status = req.status
    if req.status == "closed":
        wo.closed_at = datetime.now(_BJT)
    _add_log(db, wo.id, req.status, {"from": old_status, "comment": req.comment}, current_user.id)
    if req.status == "resolved":
        vuln = db.query(Vulnerability).filter(Vulnerability.id == wo.vuln_id).first()
        if vuln and vuln.status != "fixing":
            _add_log(db, wo.id, "vuln_status_sync", {"vuln_id": vuln.id, "from": vuln.status, "to": "fixing"}, current_user.id)
            vuln.status = "fixing"
    elif req.status == "closed":
        vuln = db.query(Vulnerability).filter(Vulnerability.id == wo.vuln_id).first()
        if vuln and vuln.status not in ("closed", "false_positive"):
            _add_log(db, wo.id, "vuln_status_sync", {"vuln_id": vuln.id, "from": vuln.status, "to": "closed"}, current_user.id)
            vuln.status = "closed"
            vuln.sla_deadline = None
    db.commit()
    db.refresh(wo)
    add_audit_log(db, current_user.username, "status_change", "work_order", wo.id,
                  detail={"from": old_status, "to": req.status}, ip_address=request.client.host)
    return _order_to_dict(wo)


@router.patch("/{order_id}/assign")
def assign_workorder(
    order_id: str, req: AssignUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    user = db.query(User).filter(User.id == req.assigned_to).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    old = wo.assigned_to
    wo.assigned_to = req.assigned_to
    _add_log(db, wo.id, "assign", {"from": old, "to": req.assigned_to}, current_user.id)
    db.commit()
    db.refresh(wo)
    add_audit_log(db, current_user.username, "assign", "work_order", wo.id,
                  detail={"assigned_to": req.assigned_to}, ip_address=request.client.host)
    return _order_to_dict(wo)


@router.post("/{order_id}/notes")
def add_note(
    order_id: str, req: NoteAdd, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    wo.internal_notes = (wo.internal_notes + "\n" if wo.internal_notes else "") + f"[{current_user.username} {datetime.now(_BJT).strftime('%Y-%m-%d %H:%M')}]\n{req.note}"
    _add_log(db, wo.id, "add_note", {"note": req.note}, current_user.id)
    db.commit()
    db.refresh(wo)
    add_audit_log(db, current_user.username, "add_note", "work_order", wo.id, ip_address=request.client.host)
    return _order_to_dict(wo)


@router.get("/{order_id}/logs")
def get_workorder_logs(order_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    logs = db.query(WorkOrderLog).filter(WorkOrderLog.order_id == order_id).order_by(WorkOrderLog.created_at.desc()).all()
    return [{
        "id": l.id, "action": l.action, "detail": l.detail, "operator": l.operator,
        "created_at": l.created_at.isoformat() if l.created_at else None,
    } for l in logs]


@router.delete("/{order_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_workorder(
    order_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    wo = db.query(WorkOrder).filter(WorkOrder.id == order_id).first()
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    db.delete(wo)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "work_order", order_id, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_workorders(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(WorkOrder).filter(WorkOrder.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "work_order", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}
