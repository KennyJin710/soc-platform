"""资产拓扑路由 — 拓扑图、节点、边、连接关系管理"""

import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from core.database import get_db
from core.rbac import require_role
from models.models import AssetConnection
from services.asset_topology import get_topology_graph, get_topology_nodes, get_topology_edges, add_connection, get_topology_statistics

logger = logging.getLogger(__name__)

router = APIRouter(tags=["asset-topology"])


class ConnectionCreate(BaseModel):
    source_asset_id: str
    target_asset_id: str
    connection_type: str = "network"
    protocol: str = ""
    port: int = 0
    weight: float = 1.0


@router.get("/graph")
def graph(business_unit: Optional[str] = None, asset_type: Optional[str] = None,
          rating: Optional[str] = None, db: Session = Depends(get_db),
          user=Depends(require_role("viewer"))):
    return {"success": True, "data": get_topology_graph(db, business_unit, asset_type, rating)}


@router.get("/nodes")
def nodes(business_unit: Optional[str] = None, asset_type: Optional[str] = None,
          rating: Optional[str] = None, page: int = Query(1, ge=1),
          page_size: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
          user=Depends(require_role("viewer"))):
    return {"success": True, "data": get_topology_nodes(db, business_unit, asset_type, rating, page, page_size)}


@router.get("/edges")
def edges(connection_type: Optional[str] = None, db: Session = Depends(get_db),
        user=Depends(require_role("viewer"))):
    return {"success": True, "data": get_topology_edges(db, connection_type)}


@router.get("/connections")
def list_connections(
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    from services.asset_topology import get_topology_edges
    return {"success": True, "data": get_topology_edges(db)}


@router.post("/connections")
def connections(body: ConnectionCreate, db: Session = Depends(get_db),
            user=Depends(require_role("security_analyst"))):
    from models.models import Asset
    from services.asset_topology import add_connection
    for aid in (body.source_asset_id, body.target_asset_id):
        if not db.query(Asset).filter(Asset.id == aid).first():
            raise HTTPException(status_code=404, detail=f"资产 {aid} 不存在")
    conn = add_connection(db, body.source_asset_id, body.target_asset_id,
                          body.connection_type, body.protocol, body.port, body.weight)
    return {"success": True, "data": {"id": conn.id}}


@router.get("/statistics")
def statistics(db: Session = Depends(get_db), user=Depends(require_role("viewer"))):
    return {"success": True, "data": get_topology_statistics(db)}
