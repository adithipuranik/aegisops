
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.schemas.network_flow import NetworkFlowCreate
from app.services.flow_ingestion import ingest_flow_batch

router = APIRouter()

@router.post("/batch")
def create_flow_batch(
    flows: list[NetworkFlowCreate],
    db: Session = Depends(get_db),
):
    try:
        return ingest_flow_batch(db, flows)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Failed to ingest network flow batch.",
        )

@router.get("/stats")
def get_ingestion_stats(
    db: Session = Depends(get_db),
):
    total_flows = (
        db.query(func.count(NetworkFlow.id)).scalar() or 0
    )

    total_bytes = (
        db.query(
            func.sum(NetworkFlow.total_forward_bytes)
            + func.sum(NetworkFlow.total_backward_bytes)
        ).scalar() or 0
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

    latest_flow = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .first()
    )

    return {
        "total_flows_ingested": total_flows,
        "total_bytes_ingested": total_bytes,
        "protocol_counts": protocol_counts,
        "latest_ingestion": (
            latest_flow.timestamp.isoformat()
            if latest_flow else None
        ),
    }