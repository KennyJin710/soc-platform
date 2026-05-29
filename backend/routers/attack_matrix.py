"""ATT&CK 矩阵路由"""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from typing import Optional

from core.database import get_db
from core.rbac import require_role, require_analyst
from models.models import User
from services import attack_matrix

router = APIRouter(tags=["attack-matrix"])


@router.get("/matrix")
def get_matrix(db: Session = Depends(get_db), user=Depends(require_role("viewer"))):
    data = attack_matrix.get_matrix_data(db)
    return {"tactics": data}


@router.get("/coverage")
def get_coverage(db: Session = Depends(get_db), user=Depends(require_role("viewer"))):
    return {"success": True, "data": attack_matrix.get_coverage_stats(db)}


@router.get("/mapping")
def get_mapping(alert_id: Optional[str] = None, db: Session = Depends(get_db), user=Depends(require_role("viewer"))):
    return {"mappings": attack_matrix.get_mapping_list(db, alert_id)}


@router.post("/mapping")
def add_mapping(data: dict, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst())):
    return attack_matrix.add_manual_mapping(db, data, current_user.id)


@router.post("/auto-map")
def auto_map(db: Session = Depends(get_db), _: User = Depends(require_analyst())):
    count = attack_matrix.auto_map_alerts(db)
    return {"new_mappings": count}
