import logging
from collections import defaultdict
from sqlalchemy.orm import Session
from sqlalchemy import func

from models.models import Asset, Vulnerability, ScanResult, AssetConnection, AssetCriticalityScore

logger = logging.getLogger(__name__)

ASSET_TYPE_WEIGHTS = {
    "database": 35, "server": 30, "network_device": 25,
    "firewall": 25, "router": 25, "switch": 25,
    "workstation": 15, "terminal": 15, "iot": 10,
}

RATING_COLORS = {"low": "#67C23A", "medium": "#409EFF", "high": "#E6A23C", "critical": "#F56C6C"}


def get_topology_graph(db: Session, business_unit: str = None, asset_type: str = None, rating: str = None):
    query = db.query(Asset).filter(Asset.status != "deleted")
    if business_unit:
        query = query.filter(Asset.business_unit == business_unit)
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    assets = query.all()
    asset_ids = {a.id for a in assets}

    if rating:
        scores = {s.asset_id: s.rating for s in
                  db.query(AssetCriticalityScore).filter(AssetCriticalityScore.asset_id.in_(asset_ids)).all()}
        assets = [a for a in assets if scores.get(a.id) == rating]
        asset_ids = {a.id for a in assets}

    connections = db.query(AssetConnection).filter(
        AssetConnection.is_active == True,
        AssetConnection.source_asset_id.in_(asset_ids),
        AssetConnection.target_asset_id.in_(asset_ids),
    ).all()

    vuln_counts = dict(
        db.query(Vulnerability.affected_asset, func.count(Vulnerability.id))
        .filter(Vulnerability.affected_asset.in_(asset_ids))
        .group_by(Vulnerability.affected_asset).all()
    )
    port_counts = {}
    if asset_ids:
        asset_ips = {a.ip_address: a.id for a in assets}
        for row in db.query(ScanResult.ip, func.count(func.distinct(ScanResult.port))) \
                .filter(ScanResult.ip.in_(asset_ips.keys()), ScanResult.state == "open") \
                .group_by(ScanResult.ip).all():
            if row[0] in asset_ips:
                port_counts[asset_ips[row[0]]] = row[1]
    criticality = {s.asset_id: {"score": s.total_score, "rating": s.rating}
                   for s in db.query(AssetCriticalityScore).filter(AssetCriticalityScore.asset_id.in_(asset_ids)).all()}

    node_conn_count = defaultdict(int)
    for c in connections:
        node_conn_count[c.source_asset_id] += 1
        node_conn_count[c.target_asset_id] += 1

    nodes = []
    for a in assets:
        crit = criticality.get(a.id, {"score": 0, "rating": "medium"})
        nodes.append({
            "id": a.id,
            "name": a.hostname or a.ip_address,
            "type": a.asset_type,
            "ip": a.ip_address,
            "business_unit": a.business_unit,
            "criticality": crit["score"],
            "rating": crit["rating"],
            "rating_color": RATING_COLORS.get(crit["rating"], "#409EFF"),
            "vulnerabilities": vuln_counts.get(a.id, 0),
            "open_ports": port_counts.get(a.id, 0),
            "connections": node_conn_count.get(a.id, 0),
            "symbolSize": max(20, min(60, 20 + node_conn_count.get(a.id, 0) * 3 + vuln_counts.get(a.id, 0) * 1.5)),
        })

    edges = [{"source": c.source_asset_id, "target": c.target_asset_id,
              "type": c.connection_type, "weight": c.weight,
              "protocol": c.protocol or "", "port": c.port or 0} for c in connections]

    return {"nodes": nodes, "edges": edges}


def get_topology_nodes(db: Session, business_unit: str = None, asset_type: str = None,
                       rating: str = None, page: int = 1, page_size: int = 50):
    query = db.query(Asset).filter(Asset.status != "deleted")
    if business_unit:
        query = query.filter(Asset.business_unit == business_unit)
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if rating:
        score_ids = [s.asset_id for s in
                     db.query(AssetCriticalityScore).filter(AssetCriticalityScore.rating == rating).all()]
        query = query.filter(Asset.id.in_(score_ids))

    total = query.count()
    assets = query.offset((page - 1) * page_size).limit(page_size).all()
    asset_ids = {a.id for a in assets}

    vuln_counts = dict(
        db.query(Vulnerability.affected_asset, func.count(Vulnerability.id))
        .filter(Vulnerability.affected_asset.in_(asset_ids)).group_by(Vulnerability.affected_asset).all()
    )
    criticality = {s.asset_id: {"score": s.total_score, "rating": s.rating}
                   for s in db.query(AssetCriticalityScore).filter(AssetCriticalityScore.asset_id.in_(asset_ids)).all()}

    items = []
    for a in assets:
        crit = criticality.get(a.id, {"score": 0, "rating": "medium"})
        items.append({
            "id": a.id, "name": a.hostname or a.ip_address, "ip": a.ip_address,
            "type": a.asset_type, "business_unit": a.business_unit,
            "criticality_score": crit["score"], "rating": crit["rating"],
            "vulnerability_count": vuln_counts.get(a.id, 0),
        })
    return {"total": total, "items": items, "page": page, "page_size": page_size}


def get_topology_edges(db: Session, connection_type: str = None):
    query = db.query(AssetConnection).filter(AssetConnection.is_active == True)
    if connection_type:
        query = query.filter(AssetConnection.connection_type == connection_type)
    conns = query.all()
    return {"total": len(conns), "items": [
        {"id": c.id, "source_id": c.source_asset_id, "target_id": c.target_asset_id,
         "type": c.connection_type, "weight": c.weight, "protocol": c.protocol or "",
         "port": c.port or 0} for c in conns
    ]}


def add_connection(db: Session, source_id: str, target_id: str, conn_type: str = "network",
                   protocol: str = "", port: int = 0, weight: float = 1.0):
    conn = AssetConnection(
        source_asset_id=source_id, target_asset_id=target_id,
        connection_type=conn_type, protocol=protocol, port=port, weight=weight,
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


def get_topology_statistics(db: Session):
    asset_count = db.query(Asset).filter(Asset.status != "deleted").count()
    edge_count = db.query(AssetConnection).filter(AssetConnection.is_active == True).count()

    vuln_counts = dict(
        db.query(Vulnerability.affected_asset, func.count(Vulnerability.id))
        .filter(Vulnerability.status != "closed", Vulnerability.status != "false_positive")
        .group_by(Vulnerability.affected_asset).all()
    )
    criticality = {s.asset_id: {"score": s.total_score, "rating": s.rating}
                   for s in db.query(AssetCriticalityScore).all()}

    conn_counts = defaultdict(int)
    for c in db.query(AssetConnection).filter(AssetConnection.is_active == True).all():
        conn_counts[c.source_asset_id] += 1
        conn_counts[c.target_asset_id] += 1

    assets = db.query(Asset).filter(Asset.status != "deleted").all()
    scored = []
    for a in assets:
        crit = criticality.get(a.id, {"score": 0, "rating": "medium"})
        scored.append({
            "id": a.id, "name": a.hostname or a.ip_address, "ip": a.ip_address,
            "type": a.asset_type, "business_unit": a.business_unit,
            "criticality_score": crit["score"], "rating": crit["rating"],
            "vulnerability_count": vuln_counts.get(a.id, 0),
            "connection_count": conn_counts.get(a.id, 0),
        })
    scored.sort(key=lambda x: x["criticality_score"], reverse=True)
    top10 = scored[:10]

    type_dist = defaultdict(int)
    for a in assets:
        type_dist[a.asset_type] += 1

    rating_dist = defaultdict(int)
    for s in criticality.values():
        rating_dist[s["rating"]] += 1
    for a in assets:
        if a.id not in criticality:
            rating_dist["medium"] += 1

    return {
        "node_count": asset_count, "edge_count": edge_count,
        "top_critical_nodes": top10,
        "type_distribution": dict(type_dist),
        "rating_distribution": dict(rating_dist),
    }
