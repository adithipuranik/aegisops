
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.network_flow import NetworkFlow
from app.models.threat import Threat
from app.services.threat_detection import analyze_network_flows
from app.services.anomaly_detection import detect_anomalies


def run_automatic_analysis(
    db: Session,
    flow_ids: list[int],
) -> dict:
    """
    Run rule-based threat detection and ML anomaly analysis
    on a specific set of imported network flows.
    """

    if not flow_ids:
        raise ValueError("At least one flow ID is required.")

    flows = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.id.in_(flow_ids))
        .order_by(NetworkFlow.timestamp.asc())
        .all()
    )

    if not flows:
        raise ValueError("No imported network flows were found.")

    # -----------------------------------------------
    # 1. RULE-BASED THREAT DETECTION
    # -----------------------------------------------

    detected_threats = analyze_network_flows(flows)

    new_threats_saved = 0
    existing_threats_updated = 0

    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }

    for detected in detected_threats:
        severity = detected["severity"]

        if severity in severity_counts:
            severity_counts[severity] += 1

        existing_threat = (
            db.query(Threat)
            .filter(
                Threat.flow_id == detected["flow_id"],
                Threat.rule_id == detected["rule_id"],
            )
            .first()
        )

        if existing_threat is None:
            db.add(
                Threat(
                    flow_id=detected["flow_id"],
                    rule_id=detected["rule_id"],
                    threat_type=detected["threat_type"],
                    severity=severity,
                    risk_score=detected["risk_score"],
                    description=detected["description"],
                    detected_at=datetime.now(timezone.utc),
                )
            )
            new_threats_saved += 1

        else:
            existing_threat.threat_type = detected["threat_type"]
            existing_threat.severity = severity
            existing_threat.risk_score = detected["risk_score"]
            existing_threat.description = detected["description"]
            existing_threat.detected_at = datetime.now(timezone.utc)

            existing_threat_updated += 1

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    # -----------------------------------------------
    # 2. MACHINE LEARNING ANOMALY DETECTION
    # -----------------------------------------------

    try:
        ml_analysis = detect_anomalies(flows)

        ml_analysis_status = "completed"

    except FileNotFoundError:
        ml_analysis = {
            "message": (
                "ML analysis skipped because no trained "
                "Isolation Forest model is available. "
                "Train the model to enable anomaly detection."
            ),
            "total_flows_analyzed": 0,
            "total_anomalies_detected": 0,
            "total_normal_flows": 0,
            "results": [],
        }

        ml_analysis_status = "skipped"

    except Exception as error:
        ml_analysis = {
            "message": (
                "ML analysis could not be completed: "
                f"{str(error)}"
            ),
            "total_flows_analyzed": 0,
            "total_anomalies_detected": 0,
            "total_normal_flows": 0,
            "results": [],
        }

        ml_analysis_status = "failed"

    # -----------------------------------------------
    # 3. COMBINED ANALYSIS SUMMARY
    # -----------------------------------------------

    return {
        "message": "Automatic network analysis completed.",
        "total_flows_analyzed": len(flows),
        "rule_based_analysis": {
            "total_threats_detected": len(detected_threats),
            "new_threats_saved": new_threats_saved,
            "existing_threats_updated": existing_threats_updated,
            "severity_counts": severity_counts,
            "detected_threats": detected_threats,
        },
        "ml_analysis_status": ml_analysis_status,
        "ml_analysis": ml_analysis,
    }
