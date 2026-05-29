import uuid
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from sqlalchemy import Column, String, DateTime, Text
from core.database import Base


class ComplianceMapping(Base):
    __tablename__ = "compliance_mappings"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    standard = Column(String(32), nullable=False, index=True)
    requirement_id = Column(String(64), nullable=False)
    requirement_name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    check_type = Column(String(16), default="automated")
    related_severity = Column(String(16), default="")
    created_at = Column(DateTime, default=lambda: datetime.now(_BJT))
