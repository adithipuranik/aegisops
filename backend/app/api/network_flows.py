
from ipaddress import ip_address

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.schemas.network_flow import (
    NetworkFlowCreate,
    NetworkFlowResponse,
)

router = APIRouter()


# --------------------------------------------------
# CREATE NETWORK FLOW
# --------------------------------------------------

@router.post(
    "/",
    response_model=NetworkFlowResponse,
    status_code=201,
)
def create_network_flow(
    flow_data: NetworkFlowCreate,
    db: Session = Depends(get_db),
):
    new_flow = NetworkFlow(**flow_data.model_dump())

    db.add(new_flow)
    db.commit()
    db.refresh(new_flow)

    return new_flow


# --------------------------------------------------
# GET NETWORK FLOWS WITH FILTERING AND PAGINATION
# --------------------------------------------------

@router.get(
    "/",
    response_model=list[NetworkFlowResponse],
)
def get_network_flows(
    protocol: str | None = Query(
        default=None,
        min_length=1,
        max_length=20,
    ),
    source_ip: str | None = Query(
        default=None,
        min_length=1,
        max_length=45,
    ),
    destination_ip: str | None = Query(
        default=None,
        min_length=1,
        max_length=45,
    ),
    skip: int = Query(
        default=0,
        ge=0,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkFlow)

    # Filter by protocol
    if protocol is not None:
        protocol = protocol.strip().upper()

        query = query.filter(
            NetworkFlow.protocol == protocol
        )

    # Filter by source IP
    if source_ip is not None:
        try:
            source_ip = str(ip_address(source_ip))
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail="Invalid source IP address",
            )

        query = query.filter(
            NetworkFlow.source_ip == source_ip
        )

    # Filter by destination IP
    if destination_ip is not None:
        try:
            destination_ip = str(ip_address(destination_ip))
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail="Invalid destination IP address",
            )

        query = query.filter(
            NetworkFlow.destination_ip == destination_ip
        )

    # Sort newest records first
    query = query.order_by(
        NetworkFlow.timestamp.desc()
    )

    # Apply pagination
    flows = query.offset(skip).limit(limit).all()

    return flows


# --------------------------------------------------
# GET NETWORK FLOW STATISTICS
# --------------------------------------------------

@router.get("/stats")
def get_network_flow_stats(
    db: Session = Depends(get_db),
):
    total_flows = (
        db.query(func.count(NetworkFlow.id)).scalar()
        or 0
    )

    unique_source_ips = (
        db.query(
            func.count(
                func.distinct(NetworkFlow.source_ip)
            )
        ).scalar()
        or 0
    )

    unique_destination_ips = (
        db.query(
            func.count(
                func.distinct(NetworkFlow.destination_ip)
            )
        ).scalar()
        or 0
    )

    total_bytes = (
        db.query(
            func.sum(NetworkFlow.total_forward_bytes)
            + func.sum(NetworkFlow.total_backward_bytes)
        ).scalar()
        or 0
    )

    average_duration = (
        db.query(
            func.avg(NetworkFlow.flow_duration)
        ).scalar()
        or 0.0
    )

    protocol_results = (
        db.query(
            NetworkFlow.protocol,
            func.count(NetworkFlow.id),
        )
        .group_by(NetworkFlow.protocol)
        .all()
    )

    protocol_counts = {
        protocol: count
        for protocol, count in protocol_results
    }

    return {
        "total_flows": total_flows,
        "unique_source_ips": unique_source_ips,
        "unique_destination_ips": unique_destination_ips,
        "total_bytes": total_bytes,
        "average_flow_duration": round(
            average_duration,
            2,
        ),
        "protocol_counts": protocol_counts,
    }


# --------------------------------------------------
# GET NETWORK FLOW BY ID
# --------------------------------------------------

@router.get(
    "/{flow_id}",
    response_model=NetworkFlowResponse,
)
def get_network_flow(
    flow_id: int,
    db: Session = Depends(get_db),
):
    flow = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.id == flow_id)
        .first()
    )

    if flow is None:
        raise HTTPException(
            status_code=404,
            detail="Network flow not found",
        )

    return flow
