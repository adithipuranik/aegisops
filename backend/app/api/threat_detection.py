
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.services.threat_detection import analyze_network_flows

router = APIRouter()

# --------------------------------------------------
# ANALYZE STORED NETWORK FLOWS
# --------------------------------------------------

@router.get("/")
def get_detected_threats(
    db: Session = Depends(get_db),
):
    # Retrieve all network flows from the database
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .all()
    )

    # Analyze the retrieved flows
    detected_threats = analyze_network_flows(flows)

    # Count threats by severity
    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }

    for threat in detected_threats:
        severity = threat["severity"]

        if severity in severity_counts:
            severity_counts[severity] += 1

    return {
        "total_flows_analyzed": len(flows),
        "total_threats_detected": len(detected_threats),
        "severity_counts": severity_counts,
        "detected_threats": detected_threats,
    }