
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    Integer,
    String
)

from backend.database import Base


class ScanRecord(Base):

    __tablename__ = "scan_records"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    scan_type = Column(
        String(30),
        nullable=False,
        index=True
    )

    input_preview = Column(
        String(250),
        nullable=False
    )

    risk_score = Column(
        Float,
        nullable=False,
        default=0.0
    )

    risk_level = Column(
        String(30),
        nullable=False,
        default="Pending"
    )

    verdict = Column(
        String(50),
        nullable=False,
        default="Pending"
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
