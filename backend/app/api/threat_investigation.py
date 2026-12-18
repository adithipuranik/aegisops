
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.services.threat_investigation import (
    investigate_network_flow,
)

router = APIRouter()

@router.get("/{flow_id}")
def get_flow_investigation(
    flow_id: int,
    db: Session = Depends(get_db),
):
    """
    Generate a detailed investigation report
    for a specific network flow.
    """

    try:
        return investigate_network_flow(
            db,
            flow_id,
        )

    except ValueError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to investigate the requested network flow.",
        )