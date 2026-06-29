import uuid
import csv
import io
import os
import json
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session

from core.database import get_db
from core.config import REPORTS_DIR
from core.rbac import require_role, require_analyst, require_admin
from models.models import User

router = APIRouter(tags=["reports"])

# 持久化存储：元数据存 JSON 文件，报告文件存 REPORTS_DIR
_META_FILE = os.path.join(REPORTS_DIR, "_meta.json")
_report_store: dict = {}


def _load_meta():
    """启动时从磁盘加载报告元数据"""
    global _report_store
    if os.path.exists(_META_FILE):
        try:
            with open(_META_FILE, 'r', encoding='utf-8') as f:
                _report_store = json.load(f)
        except (json.JSONDecodeError, IOError):
            _report_store = {}


def _save_meta():
    """元数据变更后持久化到磁盘"""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    with open(_META_FILE, 'w', encoding='utf-8') as f:
        json.dump(_report_store, f, ensure_ascii=False, indent=2)


def _scan_disk_reports():
    """扫描 REPORTS_DIR 中的报告文件，补充缺失的元数据"""
    if not os.path.isdir(REPORTS_DIR):
        return
    for fname in os.listdir(REPORTS_DIR):
        if fname.startswith('_') or not os.path.isfile(os.path.join(REPORTS_DIR, fname)):
            continue
        # 从文件名提取 report_id (uuid.ext)
        name, ext = os.path.splitext(fname)
        if len(name) < 32:
            continue
        # 可能是 uuid.pdf / uuid.html / uuid.md / uuid.docx / uuid.csv
        # 尝试找 uuid 部分
        for sep in ['-', '.']:
            if sep in name:
                parts = name.split(sep)
                # 最后一段可能是扩展名前的名称，检查是否像 uuid
                pass

        # 尝试整个 name 作为 report_id
        rid = name
        if rid not in _report_store:
            fpath = os.path.join(REPORTS_DIR, fname)
            stat = os.stat(fpath)
            # 尝试从文件名推断格式
            fmt_map = {'.pdf': 'pdf', '.html': 'html', '.md': 'markdown', '.csv': 'csv', '.docx': 'docx'}
            fmt = fmt_map.get(ext, 'unknown')
            _report_store[rid] = {
                "id": rid,
                "title": f"Report ({fmt})",
                "format": fmt,
                "created_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "file_path": fpath,
                "file_name": fname,
                "file_size": stat.st_size,
                "status": "completed",
                "recovered": True,
            }
    _save_meta()


# 模块加载时初始化
_load_meta()
_scan_disk_reports()


class ReportGenerate(BaseModel):
    scan_task_id: Optional[str] = None
    format: str = "html"
    title: str = "Security Scan Report"
    template: Optional[str] = "security_assessment"


@router.get("")
def list_reports(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    _: User = Depends(require_role("viewer")),
):
    items = list(_report_store.values())
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    total = len(items)
    start = (page - 1) * page_size
    return {"items": items[start:start + page_size], "total": total, "page": page, "page_size": page_size}


@router.get("/quick-download")
def quick_download_report(
    scan_task_id: str = Query(...),
    format: str = Query("html", pattern="^(html|pdf)$"),
    title: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
):
    from services.report_engine import generate_report as _gen
    class _Req:
        pass
    req = _Req()
    req.scan_task_id = scan_task_id
    req.format = format
    req.title = title or "扫描报告"
    req.template = None
    report = _gen(db, req)
    _report_store[report["id"]] = report
    _save_meta()
    path = report.get("file_path")
    if path and os.path.exists(path):
        fname = f"{report.get('title', 'report')}.{format}"
        return FileResponse(path, filename=fname)
    ct = "text/html" if format == "html" else "application/pdf"
    return PlainTextResponse(report.get("content", "生成失败"), media_type=ct)


@router.get("/templates")
def list_templates(_: User = Depends(require_role("viewer"))):
    from services.report_engine import REPORT_TEMPLATES
    return list(REPORT_TEMPLATES.values())


@router.post("")
def create_report_stub(
    db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    raise HTTPException(
        status_code=400,
        detail="Direct report creation is not supported. Use POST /api/v1/reports/generate to generate a report, or reports are auto-generated after scan completion.",
    )


@router.post("/generate")
def generate_report(
    req: ReportGenerate, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    from services.report_engine import generate_report as _gen
    report = _gen(db, req)
    if req.template:
        report["template"] = req.template
    _report_store[report["id"]] = report
    _save_meta()
    return report


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_reports(
    req: dict, _: User = Depends(require_admin()),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = 0
    for rid in ids:
        report = _report_store.get(rid)
        if not report:
            continue
        fpath = report.get("file_path")
        if fpath and os.path.exists(fpath):
            os.remove(fpath)
        del _report_store[rid]
        deleted += 1
    _save_meta()
    return {"deleted": deleted}


@router.get("/{report_id}")
def get_report(report_id: str, _: User = Depends(require_role("viewer"))):
    report = _report_store.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.get("/{report_id}/download")
def download_report(report_id: str, _: User = Depends(require_role("viewer"))):
    report = _report_store.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    path = report.get("file_path")
    if path and os.path.exists(path):
        return FileResponse(path, filename=report.get("file_name", os.path.basename(path)))
    # 文件不存在，尝试直接从 REPORTS_DIR 查找
    for ext in ['.pdf', '.html', '.md', '.csv', '.docx']:
        alt_path = os.path.join(REPORTS_DIR, f"{report_id}{ext}")
        if os.path.exists(alt_path):
            return FileResponse(alt_path, filename=f"{report.get('title', 'report')}{ext}")
    return PlainTextResponse(report.get("content", "Report file not found"), media_type="text/html")


@router.delete("/{report_id}", status_code=204)
def delete_report(report_id: str, _: User = Depends(require_admin())):
    if report_id not in _report_store:
        raise HTTPException(status_code=404, detail="Report not found")
    # 删除关联文件
    report = _report_store[report_id]
    fpath = report.get("file_path")
    if fpath and os.path.exists(fpath):
        os.remove(fpath)
    del _report_store[report_id]
    _save_meta()
