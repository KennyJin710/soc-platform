"""SQLAlchemy 2.0 declarative base and mixins."""

from datetime import datetime, timezone, timedelta

from sqlalchemy import DateTime, func
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
)

# 统一北京时间 UTC+8
_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


class Base(DeclarativeBase):
    """Application base model — all v5.0 models inherit from this."""
    pass


class TimestampMixin:
    """Adds created_at / updated_at to every model."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=_now, nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_now, onupdate=_now, nullable=False,
    )


class SoftDeleteMixin:
    """Adds a logical-delete flag."""

    is_deleted: Mapped[bool] = mapped_column(default=False, nullable=False)
