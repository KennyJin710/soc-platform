"""Common schemas — pagination, response wrappers."""

from typing import Any, Generic, List, Optional, TypeVar

from pydantic import BaseModel, field_validator

T = TypeVar("T")


class PaginationParams(BaseModel):
    page: int = 1
    page_size: int = 20

    @field_validator("page", "page_size")
    @classmethod
    def clamp_positive(cls, v: int) -> int:
        if v < 1:
            return 1
        if v > 100:
            return 100
        return v

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    total: int
    page: int
    page_size: int
    pages: int

    @classmethod
    def create(cls, items: List[T], total: int, params: PaginationParams) -> "PaginatedResponse[T]":
        return cls(
            items=items,
            total=total,
            page=params.page,
            page_size=params.page_size,
            pages=max(1, (total + params.page_size - 1) // params.page_size),
        )


class ApiResponse(BaseModel, Generic[T]):
    success: bool = True
    data: Optional[T] = None
    message: Optional[str] = None
    error: Optional[dict] = None


class ErrorResponse(BaseModel):
    success: bool = False
    error: dict
