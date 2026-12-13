from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from app.models.base import Base


class Threat(Base):
    __tablename__ = "threats"

    id = Column(Integer, primary_key=True, index=True)

    flow_id = Column(
        Integer,
        ForeignKey("network_flows.id"),
        nullable=False,
    )

    rule_id = Column(String(50), nullable=False)

    threat_type = Column(String(100), nullable=False)

    severity = Column(String(20), nullable=False)

    # Numerical risk score ranging from 0 to 100
    risk_score = Column(
        Integer,
        nullable=False,
        default=0,
    )

    description = Column(Text, nullable=False)

    detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Prevent duplicate detections for the same flow and rule
    __table_args__ = (
        UniqueConstraint(
            "flow_id",
            "rule_id",
            name="uq_threat_flow_rule",
        ),
    )