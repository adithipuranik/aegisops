
import ipaddress

from sqlalchemy.orm import Session

from app.models.network_flow import NetworkFlow
from app.models.threat import Threat
from app.services.anomaly_detection import detect_anomalies
from app.services.ip_threat_intelligence import enrich_ip_address


RULE_EXPLANATIONS = {
    "PORT-001": {
        "title": "Suspicious destination port",
        "explanation": (
            "The flow contacted a destination port identified "
            "by AegisOps as potentially suspicious. Such ports "
            "can be associated with remote access tools or "
            "backdoor services, but legitimate applications "
            "may also use them."
        ),
        "investigation": (
            "Identify the application using this port and "
            "verify whether the connection was authorized."
        ),
    },
    "PORT-002": {
        "title": "Risky service usage",
        "explanation": (
            "The flow used a service port associated with "
            "FTP, Telnet, or SMB. Some of these services may "
            "expose systems to security risks when improperly "
            "configured."
        ),
        "investigation": (
            "Verify whether the service is required and "
            "whether appropriate security controls are enabled."
        ),
    },
    "DATA-001": {
        "title": "High data transfer",
        "explanation": (
            "The total number of bytes transferred exceeded "
            "the configured AegisOps data-transfer threshold."
        ),
        "investigation": (
            "Review the transferred data volume, destination, "
            "and business purpose of the communication."
        ),
    },
    "PROTO-001": {
        "title": "Unusual protocol",
        "explanation": (
            "The flow used a protocol outside the currently "
            "recognized TCP, UDP, and ICMP set."
        ),
        "investigation": (
            "Identify the protocol and determine whether "
            "the communication is expected in this environment."
        ),
    },
    "PORT-003": {
        "title": "Remote access activity",
        "explanation": (
            "The flow used Remote Desktop Protocol port 3389. "
            "Remote desktop access can be legitimate, but "
            "unexpected access should be investigated."
        ),
        "investigation": (
            "Verify the source system, destination system, "
            "account authorization, and access purpose."
        ),
    },
    "SCAN-001": {
        "title": "Potential port scanning",
        "explanation": (
            "The same source IP contacted at least ten "
            "different destination ports on the same destination "
            "IP. This pattern can indicate port scanning."
        ),
        "investigation": (
            "Review the contacted ports, source system, "
            "and whether the activity came from an authorized "
            "security scanner."
        ),
    },
}


def classify_ip_address(address: str) -> dict:
    """Classify an IP address using Python's ipaddress module."""

    ip = ipaddress.ip_address(address)

    if ip.is_loopback:
        category = "LOOPBACK"
    elif ip.is_private:
        category = "PRIVATE"
    elif ip.is_multicast:
        category = "MULTICAST"
    elif ip.is_reserved:
        category = "RESERVED"
    elif ip.is_global:
        category = "PUBLIC"
    else:
        category = "OTHER"

    return {
        "address": str(ip),
        "version": ip.version,
        "category": category,
    }


def investigate_network_flow(
    db: Session,
    flow_id: int,
) -> dict:
    """Generate a detailed forensic investigation report."""

    flow = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.id == flow_id)
        .first()
    )

    if flow is None:
        raise ValueError(
            f"Network flow {flow_id} was not found."
        )

    threats = (
        db.query(Threat)
        .filter(Threat.flow_id == flow_id)
        .order_by(Threat.risk_score.desc())
        .all()
    )

    total_packets = (
        (flow.total_forward_packets or 0)
        + (flow.total_backward_packets or 0)
    )

    total_bytes = (
        (flow.total_forward_bytes or 0)
        + (flow.total_backward_bytes or 0)
    )

    highest_risk = max(
        (threat.risk_score for threat in threats),
        default=0,
    )

    if highest_risk >= 90:
        risk_level = "CRITICAL"
    elif highest_risk >= 70:
        risk_level = "HIGH"
    elif highest_risk >= 40:
        risk_level = "MEDIUM"
    elif highest_risk > 0:
        risk_level = "LOW"
    else:
        risk_level = "NO_RULE_BASED_THREATS"

    # -----------------------------------------------
    # 1. RULE-BASED FINDINGS
    # -----------------------------------------------

    investigation_findings = []

    for threat in threats:
        explanation = RULE_EXPLANATIONS.get(
            threat.rule_id,
            {
                "title": threat.threat_type,
                "explanation": (
                    "A detection rule was triggered. "
                    "Review the recorded evidence."
                ),
                "investigation": (
                    "Inspect the network flow and verify "
                    "whether the activity is expected."
                ),
            },
        )

        investigation_findings.append({
            "rule_id": threat.rule_id,
            "finding": threat.threat_type,
            "severity": threat.severity,
            "risk_score": threat.risk_score,
            "evidence": threat.description,
            "explanation": explanation["explanation"],
            "recommended_investigation": (
                explanation["investigation"]
            ),
        })

    # -----------------------------------------------
    # 2. IP THREAT INTELLIGENCE ENRICHMENT
    # -----------------------------------------------

    source_ip_intelligence = enrich_ip_address(
        flow.source_ip
    )

    destination_ip_intelligence = enrich_ip_address(
        flow.destination_ip
    )

    # -----------------------------------------------
    # 3. ML ANOMALY ANALYSIS
    # -----------------------------------------------

    ml_result = {
        "status": "unavailable",
        "prediction": None,
        "anomaly_score": None,
        "message": "No trained ML model is available.",
    }

    try:
        ml_analysis = detect_anomalies([flow])

        if ml_analysis["results"]:
            result = ml_analysis["results"][0]

            ml_result = {
                "status": "completed",
                "prediction": result["prediction"],
                "anomaly_score": result["anomaly_score"],
                "message": (
                    "Anomaly prediction completed. "
                    "An anomaly indicates unusual learned "
                    "traffic patterns, not confirmed malicious "
                    "activity."
                ),
            }

    except FileNotFoundError:
        pass

    except Exception as error:
        ml_result = {
            "status": "failed",
            "prediction": None,
            "anomaly_score": None,
            "message": str(error),
        }

    # -----------------------------------------------
    # 4. COMBINED ANALYST ASSESSMENT
    # -----------------------------------------------

    has_rule_findings = len(threats) > 0
    is_ml_anomaly = (
        ml_result["prediction"] == "ANOMALY"
    )

    if has_rule_findings and is_ml_anomaly:
        assessment = "MULTIPLE_INDICATORS"
        assessment_description = (
            "Rule-based detections and ML anomaly analysis "
            "both identified indicators requiring investigation."
        )

    elif has_rule_findings:
        assessment = "RULE_BASED_INDICATORS"
        assessment_description = (
            "One or more rule-based detections were recorded. "
            "Review their evidence and verify whether the "
            "activity is authorized."
        )

    elif is_ml_anomaly:
        assessment = "ML_ANOMALY_ONLY"
        assessment_description = (
            "The ML model identified unusual traffic patterns, "
            "but no existing rule-based threat was recorded. "
            "Investigate the flow before drawing conclusions."
        )

    elif ml_result["status"] == "completed":
        assessment = "NO_CURRENT_INDICATORS"
        assessment_description = (
            "No rule-based threat or ML anomaly was identified "
            "for this flow. This does not guarantee that the "
            "traffic is completely safe."
        )

    else:
        assessment = "PARTIAL_ANALYSIS"
        assessment_description = (
            "Rule-based analysis completed, but ML analysis "
            "was unavailable or unsuccessful."
        )

    # -----------------------------------------------
    # 5. RECOMMENDED ANALYST ACTIONS
    # -----------------------------------------------

    recommendations = []

    for finding in investigation_findings:
        action = finding["recommended_investigation"]

        if action not in recommendations:
            recommendations.append(action)

    if is_ml_anomaly:
        recommendations.append(
            "Compare this flow with normal traffic patterns "
            "and inspect related flows from the same source."
        )

    if not has_rule_findings and not is_ml_anomaly:
        recommendations.append(
            "Continue monitoring if the communication is "
            "unexpected or inconsistent with normal activity."
        )

    if not recommendations:
        recommendations.append(
            "Review the available network context and "
            "confirm whether the activity is expected."
        )

    # -----------------------------------------------
    # 6. FINAL INVESTIGATION REPORT
    # -----------------------------------------------

    return {
        "flow_id": flow.id,

        "investigation_summary": {
            "risk_level": risk_level,
            "highest_risk_score": highest_risk,
            "total_rule_based_findings": len(threats),
        },

        "analyst_assessment": {
            "classification": assessment,
            "description": assessment_description,
            "rule_based_indicators": has_rule_findings,
            "ml_anomaly_indicator": is_ml_anomaly,
        },

        "network_details": {
            "source_ip": classify_ip_address(flow.source_ip),
            "destination_ip": classify_ip_address(
                flow.destination_ip
            ),
            "source_port": flow.source_port,
            "destination_port": flow.destination_port,
            "protocol": flow.protocol,
            "timestamp": flow.timestamp,
        },

        "ip_threat_intelligence": {
            "source": source_ip_intelligence,
            "destination": destination_ip_intelligence,
        },

        "traffic_statistics": {
            "flow_duration_seconds": flow.flow_duration,
            "total_packets": total_packets,
            "forward_packets": flow.total_forward_packets,
            "backward_packets": flow.total_backward_packets,
            "total_bytes": total_bytes,
            "forward_bytes": flow.total_forward_bytes,
            "backward_bytes": flow.total_backward_bytes,
        },

        "rule_based_findings": investigation_findings,

        "ml_analysis": ml_result,

        "recommended_actions": recommendations,

        "disclaimer": (
            "These findings are investigation indicators, "
            "not confirmation of malicious activity. "
            "External IP reputation data may be unavailable "
            "or incomplete."
        ),
    }
