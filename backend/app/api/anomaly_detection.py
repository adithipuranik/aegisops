
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.services.anomaly_detection import (
    detect_anomalies,
    get_model_status,
    train_and_save_model,
)

router = APIRouter()


@router.post("/train")
def train_anomaly_model(
    contamination: float = Query(
        default=0.05,
        ge=0.01,
        le=0.20,
    ),
    db: Session = Depends(get_db),
):
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .all()
    )

    try:
        return train_and_save_model(
            flows,
            contamination=contamination,
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/analyze")
def analyze_network_anomalies(
    db: Session = Depends(get_db),
):
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .all()
    )

    try:
        return detect_anomalies(flows)

    except FileNotFoundError as error:
        raise HTTPException(status_code=409, detail=str(error))

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/status")
def anomaly_model_status():
    try:
        return get_model_status()

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve model status.",
        )
