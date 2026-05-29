"""Global search API — v2 routes."""

import logging

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from typing import Optional

from api.deps import get_db, get_current_user
from schemas.search import SearchResponse, SuggestResponse
from services import search as search_svc

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("", response_model=SearchResponse)
def global_search(
    query: Optional[str] = Query(None, min_length=1, max_length=200, description="Search keyword"),
    q: Optional[str] = Query(None, min_length=1, max_length=200, description="Search keyword alias (q)"),
    categories: str = Query(None, description="Comma-separated categories: assets,vulnerabilities,pocs,scan_tasks,reports"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Global search across assets, vulnerabilities, POCs, scan tasks, and reports."""
    # Accept both 'query' and 'q' parameter names for frontend compatibility
    keyword = query or q
    if not keyword:
        from fastapi import HTTPException
        raise HTTPException(status_code=422, detail="query or q parameter is required")

    cat_list = None
    if categories:
        cat_list = [c.strip() for c in categories.split(",") if c.strip()]
    result = search_svc.global_search(db, keyword, page, page_size, cat_list)
    return SearchResponse(**result)


@router.get("/suggest", response_model=SuggestResponse)
def suggest(
    query: Optional[str] = Query(None, min_length=1, max_length=200),
    q: Optional[str] = Query(None, min_length=1, max_length=200),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Search suggestions for auto-complete (max 10 results)."""
    keyword = query or q
    if not keyword:
        from fastapi import HTTPException
        raise HTTPException(status_code=422, detail="query or q parameter is required")
    suggestions = search_svc.suggest(db, keyword, limit=10)
    return SuggestResponse(query=keyword, suggestions=suggestions)
