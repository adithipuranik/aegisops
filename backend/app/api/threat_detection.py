
import csv
import io
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func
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
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .all()
    )

    detected_threats = analyze_network_flows(flows)

    new_threats = []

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
                risk_score=detected["risk_score"],
                description=detected["description"],
                detected_at=datetime.now(timezone.utc),
            )

            db.add(threat_record)
            new_threats.append(detected)

        else:
            existing_threat.threat_type = detected["threat_type"]
            existing_threat.severity = detected["severity"]
            existing_threat.risk_score = detected["risk_score"]
            existing_threat.description = detected["description"]

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save detected threats",
        )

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
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(Threat)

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
                "risk_score": threat.risk_score,
                "description": threat.description,
                "detected_at": threat.detected_at,
            }
            for threat in threats
        ],
    }


# --------------------------------------------------
# ANALYTICS 1: THREAT COUNTS BY SEVERITY
# --------------------------------------------------

@router.get("/analytics/severity")
def get_threat_severity_analytics(
    db: Session = Depends(get_db),
):
    severity_levels = [
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]

    severity_counts = {
        severity: 0
        for severity in severity_levels
    }

    results = (
        db.query(
            Threat.severity,
            func.count(Threat.id),
        )
        .group_by(Threat.severity)
        .all()
    )

    for severity, count in results:
        if severity in severity_counts:
            severity_counts[severity] = count

    total_threats = sum(severity_counts.values())

    average_risk_score = (
        db.query(func.avg(Threat.risk_score))
        .scalar()
    )

    maximum_risk_score = (
        db.query(func.max(Threat.risk_score))
        .scalar()
    )

    return {
        "total_threats": total_threats,
        "severity_counts": severity_counts,
        "average_risk_score": round(
            average_risk_score or 0,
            2,
        ),
        "maximum_risk_score": maximum_risk_score or 0,
    }


# --------------------------------------------------
# ANALYTICS 2: THREAT STATISTICS BY DETECTION RULE
# --------------------------------------------------

@router.get("/analytics/rules")
def get_threat_rule_analytics(
    db: Session = Depends(get_db),
):
    results = (
        db.query(
            Threat.rule_id,
            Threat.threat_type,
            func.count(Threat.id).label("total_detections"),
            func.avg(Threat.risk_score).label("average_risk_score"),
            func.max(Threat.risk_score).label("maximum_risk_score"),
        )
        .group_by(
            Threat.rule_id,
            Threat.threat_type,
        )
        .order_by(
            func.count(Threat.id).desc()
        )
        .all()
    )

    rule_statistics = []

    for result in results:
        rule_statistics.append(
            {
                "rule_id": result.rule_id,
                "threat_type": result.threat_type,
                "total_detections": result.total_detections,
                "average_risk_score": round(
                    result.average_risk_score or 0,
                    2,
                ),
                "maximum_risk_score": (
                    result.maximum_risk_score or 0
                ),
            }
        )

    return {
        "total_rules_triggered": len(rule_statistics),
        "rule_statistics": rule_statistics,
    }


# --------------------------------------------------
# ANALYTICS 3: THREAT TRENDS OVER TIME
# --------------------------------------------------

@router.get("/analytics/trends")
def get_threat_trends(
    db: Session = Depends(get_db),
):
    date_expression = func.date(Threat.detected_at)

    results = (
        db.query(
            date_expression.label("threat_date"),
            Threat.severity,
            func.count(Threat.id).label("total"),
        )
        .group_by(
            date_expression,
            Threat.severity,
        )
        .order_by(date_expression.asc())
        .all()
    )

    daily_trends = {}

    for result in results:
        threat_date = str(result.threat_date)

        if threat_date not in daily_trends:
            daily_trends[threat_date] = {
                "date": threat_date,
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0,
                "total_threats": 0,
            }

        daily_trends[threat_date][result.severity] = (
            result.total
        )

        daily_trends[threat_date]["total_threats"] += (
            result.total
        )

    return {
        "total_days_with_threats": len(daily_trends),
        "daily_trends": list(daily_trends.values()),
    }


# --------------------------------------------------
# DAY 13: EXPORT THREAT HISTORY AS CSV
# --------------------------------------------------

@router.get("/export/csv")
def export_threat_history_csv(
    db: Session = Depends(get_db),
):
    threats = (
        db.query(Threat)
        .order_by(Threat.detected_at.desc())
        .all()
    )

    csv_buffer = io.StringIO()

    csv_writer = csv.writer(csv_buffer)

    # Write CSV column headings
    csv_writer.writerow([
        "Threat ID",
        "Flow ID",
        "Rule ID",
        "Threat Type",
        "Severity",
        "Risk Score",
        "Description",
        "Detected At",
    ])

    # Write threat records
    for threat in threats:
        csv_writer.writerow([
            threat.id,
            threat.flow_id,
            threat.rule_id,
            threat.threat_type,
            threat.severity,
            threat.risk_score,
            threat.description,
            threat.detected_at,
        ])

    csv_content = csv_buffer.getvalue()

    csv_buffer.close()

    return StreamingResponse(
        iter([csv_content]),
        media_type="text/csv",
        headers={
            "Content-Disposition": (
                "attachment; filename=aegisops_threat_history.csv"
            )
        },
    )
