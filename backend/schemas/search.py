"""Search schemas."""

from typing import Optional

from pydantic import BaseModel, Field


class SearchParams(BaseModel):
    query: str = Field(..., min_length=1, max_length=200)
    categories: Optional[list[str]] = Field(
        None,
        description="Filter categories: assets, vulnerabilities, pocs, scan_tasks, reports",
    )
    page: int = Field(1, ge=1, le=100)
    page_size: int = Field(20, ge=1, le=100)


class SearchResultItem(BaseModel):
    category: str
    id: str
    title: str
    description: Optional[str] = None
    extra: Optional[dict] = None


class SearchResponse(BaseModel):
    total: int
    page: int
    page_size: int
    results: list[SearchResultItem]


class SuggestResponse(BaseModel):
    query: str
    suggestions: list[str]
