
from sqlalchemy.orm import Session

from app.models.network_flow import NetworkFlow
from app.schemas.network_flow import NetworkFlowCreate

MAX_BATCH_SIZE = 1000

def ingest_flow_batch(
    db: Session,
    flows: list[NetworkFlowCreate],
) -> dict:
    """
    Validate and persist a batch of network flows.

    The batch is saved in a single database transaction.
    """

    if not flows:
        raise ValueError("At least one network flow is required.")

    if len(flows) > MAX_BATCH_SIZE:
        raise ValueError(
            f"Batch size cannot exceed {MAX_BATCH_SIZE} records."
        )

    records = [
        NetworkFlow(**flow.model_dump())
        for flow in flows
    ]

    try:
        db.add_all(records)
        db.commit()

        for record in records:
            db.refresh(record)

    except Exception:
        db.rollback()
        raise

    return {
        "message": "Network flow batch ingested successfully.",
        "total_received": len(flows),
        "total_ingested": len(records),
        "total_rejected": 0,
        "records": [
            {
                "id": record.id,
                "source_ip": record.source_ip,
                "destination_ip": record.destination_ip,
                "protocol": record.protocol,
                "timestamp": record.timestamp,
            }
            for record in records
        ],
    }