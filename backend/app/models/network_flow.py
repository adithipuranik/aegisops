from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    Integer,
    String,
)

from app.models.base import Base


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)

    # Source and destination information
    source_ip = Column(String(45), nullable=False)
    destination_ip = Column(String(45), nullable=False)

    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)

    # Network protocol
    protocol = Column(String(20), nullable=False)

    # Traffic statistics
    flow_duration = Column(Float, nullable=False, default=0.0)

    total_forward_packets = Column(Integer, nullable=False, default=0)
    total_backward_packets = Column(Integer, nullable=False, default=0)

    total_forward_bytes = Column(Integer, nullable=False, default=0)
    total_backward_bytes = Column(Integer, nullable=False, default=0)

    # Flow creation timestamp
    timestamp = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )