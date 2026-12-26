from scapy.all import PcapReader, IP, TCP
from collections import defaultdict
from pathlib import Path

def detect_port_scans(pcap_file, threshold=10):
    port_activity = defaultdict(set)

    with PcapReader(pcap_file) as packets:
        for packet in packets:
            if IP in packet and TCP in packet:
                tcp = packet[TCP]

                # Count initial TCP SYN packets only
                if tcp.flags & 0x02 and not tcp.flags & 0x10:
                    source_ip = packet[IP].src
                    destination_port = tcp.dport
                    port_activity[source_ip].add(destination_port)

    alerts = []

    for source_ip, ports in port_activity.items():
        if len(ports) >= threshold:
            alerts.append({
                "type": "Possible TCP Port Scan",
                "source_ip": source_ip,
                "ports_scanned": len(ports),
                "severity": "Medium"
            })

    return alerts


if __name__ == "__main__":
    pcap_file = Path(__file__).resolve().parent.parent / "evidence" / "network_capture.pcap"

    if not pcap_file.exists():
        print(f"PCAP file not found: {pcap_file}")
    else:
        alerts = detect_port_scans(str(pcap_file))

        if alerts:
            for alert in alerts:
                print("[ALERT]", alert)
        else:
            print("[INFO] No possible TCP port scans detected.")
