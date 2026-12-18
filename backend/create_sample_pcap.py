
from scapy.all import IP, TCP, wrpcap

packets = []

source_ip = "192.168.1.10"
destination_ip = "192.168.1.20"

# Create TCP traffic to ten different destination ports.
for port in range(8000, 8010):
    packet = (
        IP(src=source_ip, dst=destination_ip)
        / TCP(sport=50000 + port - 8000, dport=port)
    )
    packets.append(packet)

# Add traffic to a suspicious destination port.
suspicious_packet = (
    IP(src=source_ip, dst=destination_ip)
    / TCP(sport=55000, dport=4444)
)
packets.append(suspicious_packet)

# Add a reverse-direction packet.
reverse_packet = (
    IP(src=destination_ip, dst=source_ip)
    / TCP(sport=4444, dport=55000)
)
packets.append(reverse_packet)

wrpcap("sample_test.pcap", packets)

print("Sample PCAP created successfully.")
print("Total packets:", len(packets))
print("File: sample_test.pcap")
