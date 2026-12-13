from collections import defaultdict

from app.models.network_flow import NetworkFlow


# --------------------------------------------------
# THREAT DETECTION RULES
# --------------------------------------------------

# Suspicious ports are indicators of potentially risky
# activity, not proof of malicious behavior.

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

# Remote Desktop can be legitimate, but unexpected
# external RDP activity may warrant investigation.
REMOTE_ACCESS_PORTS = {
    3389: "Remote Desktop Protocol (RDP)",
}

# Initial thresholds. These are heuristics and can
# be tuned later using datasets and observed traffic.
MEDIUM_DATA_TRANSFER_THRESHOLD = 10 * 1024 * 1024
HIGH_DATA_TRANSFER_THRESHOLD = 50 * 1024 * 1024

# Port scan heuristic:
# A source contacting 10 or more distinct destination
# ports on the same destination may indicate scanning.
PORT_SCAN_THRESHOLD = 10


# --------------------------------------------------
# RISK SCORE CONFIGURATION
# --------------------------------------------------

SEVERITY_RISK_SCORES = {
    "CRITICAL": 95,
    "HIGH": 80,
    "MEDIUM": 55,
    "LOW": 25,
}


def calculate_risk_score(severity: str) -> int:
    """
    Convert threat severity into a numerical risk score.

    Scores range from 0 to 100.
    These are heuristic scores, not probabilities.
    """

    return SEVERITY_RISK_SCORES.get(
        severity.upper(),
        0,
    )


# --------------------------------------------------
# THREAT CREATION HELPER
# --------------------------------------------------

def create_threat(
    rule_id: str,
    threat_type: str,
    severity: str,
    description: str,
) -> dict:
    """
    Create a standardized threat record containing
    severity and a numerical risk score.
    """

    return {
        "rule_id": rule_id,
        "threat_type": threat_type,
        "severity": severity,
        "risk_score": calculate_risk_score(severity),
        "description": description,
    }


# --------------------------------------------------
# DETECT THREATS IN A SINGLE NETWORK FLOW
# --------------------------------------------------

def detect_threats(flow: NetworkFlow) -> list[dict]:
    """
    Analyze an individual network flow using
    rule-based threat detection.
    """

    threats = []

    total_bytes = (
        (flow.total_forward_bytes or 0)
        + (flow.total_backward_bytes or 0)
    )

    destination_port = flow.destination_port
    protocol = (flow.protocol or "").upper()

    # --------------------------------------------------
    # RULE 1: SUSPICIOUS DESTINATION PORTS
    # --------------------------------------------------

    if destination_port in SUSPICIOUS_PORTS:
        threats.append(
            create_threat(
                rule_id="PORT-001",
                threat_type="Suspicious Port Activity",
                severity="HIGH",
                description=SUSPICIOUS_PORTS[destination_port],
            )
        )

    # --------------------------------------------------
    # RULE 2: RISKY SERVICE PORTS
    # --------------------------------------------------

    if destination_port in RISKY_SERVICE_PORTS:
        threats.append(
            create_threat(
                rule_id="PORT-002",
                threat_type="Risky Service Usage",
                severity="MEDIUM",
                description=(
                    f"Traffic detected on "
                    f"{RISKY_SERVICE_PORTS[destination_port]} "
                    f"(port {destination_port})"
                ),
            )
        )

    # --------------------------------------------------
    # RULE 3: HIGH DATA TRANSFER
    # --------------------------------------------------

    if total_bytes >= HIGH_DATA_TRANSFER_THRESHOLD:
        threats.append(
            create_threat(
                rule_id="DATA-001",
                threat_type="High Data Transfer",
                severity="HIGH",
                description=(
                    f"Large data transfer detected: "
                    f"{total_bytes} bytes"
                ),
            )
        )

    elif total_bytes >= MEDIUM_DATA_TRANSFER_THRESHOLD:
        threats.append(
            create_threat(
                rule_id="DATA-001",
                threat_type="High Data Transfer",
                severity="MEDIUM",
                description=(
                    f"Elevated data transfer detected: "
                    f"{total_bytes} bytes"
                ),
            )
        )

    # --------------------------------------------------
    # RULE 4: UNUSUAL PROTOCOL
    # --------------------------------------------------

    known_protocols = {"TCP", "UDP", "ICMP"}

    if protocol not in known_protocols:
        threats.append(
            create_threat(
                rule_id="PROTO-001",
                threat_type="Unusual Protocol",
                severity="LOW",
                description=(
                    f"Unrecognized protocol: {flow.protocol}"
                ),
            )
        )

    # --------------------------------------------------
    # RULE 5: REMOTE DESKTOP ACTIVITY
    # --------------------------------------------------

    if destination_port in REMOTE_ACCESS_PORTS:
        threats.append(
            create_threat(
                rule_id="PORT-003",
                threat_type="Remote Access Activity",
                severity="MEDIUM",
                description=(
                    f"Traffic detected on "
                    f"{REMOTE_ACCESS_PORTS[destination_port]} "
                    f"(port {destination_port}). "
                    f"Verify whether this access is authorized."
                ),
            )
        )

    return threats


# --------------------------------------------------
# DETECT POTENTIAL PORT SCANNING
# --------------------------------------------------

def detect_port_scans(
    flows: list[NetworkFlow],
) -> list[dict]:
    """
    Detect potential port scanning by examining
    multiple network flows.

    A scan indicator is generated when a source IP
    contacts at least PORT_SCAN_THRESHOLD distinct
    destination ports on the same destination IP.
    """

    scan_groups = defaultdict(list)

    for flow in flows:
        if flow.destination_port is None:
            continue

        group_key = (
            flow.source_ip,
            flow.destination_ip,
        )

        scan_groups[group_key].append(flow)

    detected_scans = []

    for (source_ip, destination_ip), grouped_flows in (
        scan_groups.items()
    ):
        unique_ports = {
            flow.destination_port
            for flow in grouped_flows
            if flow.destination_port is not None
        }

        if len(unique_ports) >= PORT_SCAN_THRESHOLD:
            representative_flow = grouped_flows[0]

            detected_scans.append(
                {
                    "flow_id": representative_flow.id,
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "destination_port": representative_flow.destination_port,
                    "protocol": representative_flow.protocol,
                    **create_threat(
                        rule_id="SCAN-001",
                        threat_type="Potential Port Scanning",
                        severity="HIGH",
                        description=(
                            f"Source IP {source_ip} contacted "
                            f"{len(unique_ports)} distinct destination "
                            f"ports on {destination_ip}. "
                            f"Potential port scanning activity."
                        ),
                    ),
                }
            )

    return detected_scans


# --------------------------------------------------
# ANALYZE A COLLECTION OF NETWORK FLOWS
# --------------------------------------------------

def analyze_network_flows(
    flows: list[NetworkFlow],
) -> list[dict]:
    """
    Analyze a collection of network flows.

    Performs:
    1. Individual flow threat detection.
    2. Collection-level potential port scan detection.
    """

    detected_threats = []

    # --------------------------------------------------
    # INDIVIDUAL FLOW ANALYSIS
    # --------------------------------------------------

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

    # --------------------------------------------------
    # COLLECTION-LEVEL PORT SCAN ANALYSIS
    # --------------------------------------------------

    scan_threats = detect_port_scans(flows)

    detected_threats.extend(scan_threats)

    return detected_threats