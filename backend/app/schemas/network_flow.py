
import ipaddress
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkFlowCreate(BaseModel):
    source_ip: str = Field(min_length=1, max_length=45)
    destination_ip: str = Field(min_length=1, max_length=45)

    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)

    protocol: str = Field(min_length=1, max_length=20)

    flow_duration: float = Field(default=0.0, ge=0)

    total_forward_packets: int = Field(default=0, ge=0)
    total_backward_packets: int = Field(default=0, ge=0)

    total_forward_bytes: int = Field(default=0, ge=0)
    total_backward_bytes: int = Field(default=0, ge=0)

    # Optional capture timestamp. If omitted, the database
    # uses its existing default timestamp.
    timestamp: datetime | None = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        try:
            parsed_ip = ipaddress.ip_address(value)
            return str(parsed_ip)
        except ValueError:
            raise ValueError("Invalid IP address")

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: str) -> str:
        return value.strip().upper()


class NetworkFlowResponse(NetworkFlowCreate):
    id: int
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)
