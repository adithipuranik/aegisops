
from collections import defaultdict
from datetime import datetime, timezone
from io import BytesIO

from scapy.all import (
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    PcapReader,
    PcapNgReader,
)

from app.schemas.network_flow import NetworkFlowCreate


MAX_PCAP_PACKETS = 100_000
MAX_PCAP_FLOWS = 1_000


def get_packet_protocol(packet) -> str | None:
    """Identify the network transport protocol."""

    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if ICMP in packet:
        return "ICMP"

    if IP in packet:
        return str(packet[IP].proto)

    if IPv6 in packet:
        return str(packet[IPv6].nh)

    return None


def extract_packet_details(packet):
    """Extract addresses, ports and protocol from a packet."""

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    else:
        return None

    protocol = get_packet_protocol(packet)

    if protocol is None:
        return None

    source_port = None
    destination_port = None

    if TCP in packet:
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)

    elif UDP in packet:
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
    }


def extract_flows_from_pcap(
    file_content: bytes,
) -> list[NetworkFlowCreate]:
    """
    Parse a PCAP or PCAPNG file and aggregate packets
    into bidirectional network flows.

    The first observed packet determines the forward
    direction of each flow.
    """

    if not file_content:
        raise ValueError("The uploaded PCAP file is empty.")

    flow_groups = {}

    packet_count = 0
    ignored_packets = 0

    try:
        if file_content.startswith(b"\x0a\x0d\x0d\x0a"):
            reader = PcapNgReader(BytesIO(file_content))
        else:
            reader = PcapReader(BytesIO(file_content))

        try:
            for packet in reader:
                packet_count += 1

                if packet_count > MAX_PCAP_PACKETS:
                    raise ValueError(
                        f"PCAP packet limit exceeded. "
                        f"Maximum allowed: {MAX_PCAP_PACKETS}."
                    )

                details = extract_packet_details(packet)

                if details is None:
                    ignored_packets += 1
                    continue

                source = (
                    details["source_ip"],
                    details["source_port"],
                )

                destination = (
                    details["destination_ip"],
                    details["destination_port"],
                )

                endpoints = tuple(sorted((source, destination)))

                flow_key = (
                    details["protocol"],
                    endpoints,
                )

                packet_timestamp = float(packet.time)
                packet_size = len(packet)

                if flow_key not in flow_groups:
                    flow_groups[flow_key] = {
                        "source_ip": details["source_ip"],
                        "destination_ip": details["destination_ip"],
                        "source_port": details["source_port"],
                        "destination_port": details["destination_port"],
                        "protocol": details["protocol"],
                        "first_seen": packet_timestamp,
                        "last_seen": packet_timestamp,
                        "forward_packets": 0,
                        "backward_packets": 0,
                        "forward_bytes": 0,
                        "backward_bytes": 0,
                    }

                    if len(flow_groups) > MAX_PCAP_FLOWS:
                        raise ValueError(
                            f"PCAP flow limit exceeded. "
                            f"Maximum allowed: {MAX_PCAP_FLOWS}."
                        )

                flow = flow_groups[flow_key]

                flow["first_seen"] = min(
                    flow["first_seen"],
                    packet_timestamp,
                )

                flow["last_seen"] = max(
                    flow["last_seen"],
                    packet_timestamp,
                )

                is_forward = (
                    details["source_ip"] == flow["source_ip"]
                    and details["destination_ip"] == flow["destination_ip"]
                    and details["source_port"] == flow["source_port"]
                    and details["destination_port"] == flow["destination_port"]
                )

                if is_forward:
                    flow["forward_packets"] += 1
                    flow["forward_bytes"] += packet_size

                else:
                    flow["backward_packets"] += 1
                    flow["backward_bytes"] += packet_size

        finally:
            reader.close()

    except ValueError:
        raise

    except Exception as error:
        raise ValueError(
            "Unable to parse the uploaded capture. "
            "Ensure it is a valid PCAP or PCAPNG file."
        ) from error

    if not flow_groups:
        raise ValueError(
            "No supported IP network flows were found in the capture."
        )

    network_flows = []

    for flow in flow_groups.values():
        duration = max(
            0.0,
            flow["last_seen"] - flow["first_seen"],
        )

        capture_timestamp = datetime.fromtimestamp(
            flow["first_seen"],
            tz=timezone.utc,
        )

        network_flows.append(
            NetworkFlowCreate(
                source_ip=flow["source_ip"],
                destination_ip=flow["destination_ip"],
                source_port=flow["source_port"],
                destination_port=flow["destination_port"],
                protocol=flow["protocol"],
                flow_duration=duration,
                total_forward_packets=flow["forward_packets"],
                total_backward_packets=flow["backward_packets"],
                total_forward_bytes=flow["forward_bytes"],
                total_backward_bytes=flow["backward_bytes"],
                timestamp=capture_timestamp,
            )
        )

    return network_flows
