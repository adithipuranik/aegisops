
from app.models.network_flow import NetworkFlow


# --------------------------------------------------
# THREAT DETECTION RULES
# --------------------------------------------------

# These ports can be associated with suspicious or
# potentially risky services. They are indicators,
# not proof of malicious activity.
SUSPICIOUS_PORTS = {
    4444: "Potential remote access or backdoor port",
    1337: "Potential suspicious service port",
    31337: "Potential backdoor service port",
}

RISKY_SERVICE_PORTS = {
    21: "FTP service",
    23: "Telnet service",
    445: "SMB service",
}

# Thresholds are initial heuristics and will be tuned later.
MEDIUM_DATA_TRANSFER_THRESHOLD = 10 * 1024 * 1024
HIGH_DATA_TRANSFER_THRESHOLD = 50 * 1024 * 1024


# --------------------------------------------------
# DETECT THREATS IN A NETWORK FLOW
# --------------------------------------------------

def detect_threats(flow: NetworkFlow) -> list[dict]:
    threats = []

    total_bytes = (
        (flow.total_forward_bytes or 0)
        + (flow.total_backward_bytes or 0)
    )

    destination_port = flow.destination_port

    # Rule 1: Suspicious destination ports
    if destination_port in SUSPICIOUS_PORTS:
        threats.append(
            {
                "rule_id": "PORT-001",
                "threat_type": "Suspicious Port Activity",
                "severity": "HIGH",
                "description": SUSPICIOUS_PORTS[destination_port],
            }
        )

    # Rule 2: Risky service ports
    if destination_port in RISKY_SERVICE_PORTS:
        threats.append(
            {
                "rule_id": "PORT-002",
                "threat_type": "Risky Service Usage",
                "severity": "MEDIUM",
                "description": (
                    f"Traffic detected on "
                    f"{RISKY_SERVICE_PORTS[destination_port]} "
                    f"(port {destination_port})"
                ),
            }
        )

    # Rule 3: High data transfer
    if total_bytes >= HIGH_DATA_TRANSFER_THRESHOLD:
        threats.append(
            {
                "rule_id": "DATA-001",
                "threat_type": "High Data Transfer",
                "severity": "HIGH",
                "description": (
                    f"Large data transfer detected: "
                    f"{total_bytes} bytes"
                ),
            }
        )

    elif total_bytes >= MEDIUM_DATA_TRANSFER_THRESHOLD:
        threats.append(
            {
                "rule_id": "DATA-001",
                "threat_type": "High Data Transfer",
                "severity": "MEDIUM",
                "description": (
                    f"Elevated data transfer detected: "
                    f"{total_bytes} bytes"
                ),
            }
        )

    # Rule 4: Unknown or unusual protocol
    known_protocols = {"TCP", "UDP", "ICMP"}

    if flow.protocol.upper() not in known_protocols:
        threats.append(
            {
                "rule_id": "PROTO-001",
                "threat_type": "Unusual Protocol",
                "severity": "LOW",
                "description": (
                    f"Unrecognized protocol: {flow.protocol}"
                ),
            }
        )

    # Return all detected threat indicators
    return threats


# --------------------------------------------------
# ANALYZE A COLLECTION OF NETWORK FLOWS
# --------------------------------------------------

def analyze_network_flows(
    flows: list[NetworkFlow],
) -> list[dict]:
    detected_threats = []

    for flow in flows:
        threats = detect_threats(flow)

        for threat in threats:
            detected_threats.append(
                {
                    "flow_id": flow.id,
                    "source_ip": flow.source_ip,
                    "destination_ip": flow.destination_ip,
                    "destination_port": flow.destination_port,
                    "protocol": flow.protocol,
                    **threat,
                }
            )

    return detected_threats
