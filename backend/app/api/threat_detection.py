
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat
from app.services.threat_detection import analyze_network_flows

router = APIRouter()

# --------------------------------------------------
# ANALYZE NETWORK FLOWS AND SAVE DETECTED THREATS
# --------------------------------------------------

@router.get("/")
def get_detected_threats(
    db: Session = Depends(get_db),
):
    # Retrieve all network flows
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .all()
    )

    # Analyze flows using the existing detection engine
    detected_threats = analyze_network_flows(flows)

    new_threats = []

    # Persist detections without creating duplicates
    for detected in detected_threats:
        existing_threat = (
            db.query(Threat)
            .filter(
                Threat.flow_id == detected["flow_id"],
                Threat.rule_id == detected["rule_id"],
            )
            .first()
        )

        if existing_threat is None:
            threat_record = Threat(
                flow_id=detected["flow_id"],
                rule_id=detected["rule_id"],
                threat_type=detected["threat_type"],
                severity=detected["severity"],
                description=detected["description"],
                detected_at=datetime.now(timezone.utc),
            )

            db.add(threat_record)
            new_threats.append(detected)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save detected threats",
        )

    # Count severity levels for the current scan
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
        "new_threats_saved": len(new_threats),
        "severity_counts": severity_counts,
        "detected_threats": detected_threats,
    }

# --------------------------------------------------
# GET PERSISTENT THREAT HISTORY
# --------------------------------------------------

@router.get("/history")
def get_threat_history(
    severity: str | None = Query(
        default=None,
        min_length=1,
        max_length=20,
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
    query = db.query(Threat)

    # Filter by severity
    if severity is not None:
        severity = severity.strip().upper()

        allowed_severities = {
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
        }

        if severity not in allowed_severities:
            raise HTTPException(
                status_code=422,
                detail="Invalid severity level",
            )

        query = query.filter(
            Threat.severity == severity
        )

    total_records = query.count()

    threats = (
        query.order_by(Threat.detected_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "total_records": total_records,
        "returned_records": len(threats),
        "threat_history": [
            {
                "id": threat.id,
                "flow_id": threat.flow_id,
                "rule_id": threat.rule_id,
                "threat_type": threat.threat_type,
                "severity": threat.severity,
                "description": threat.description,
                "detected_at": threat.detected_at,
            }
            for threat in threats
        ],
    }