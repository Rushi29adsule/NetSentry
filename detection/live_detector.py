from scapy.all import sniff, IP, TCP
from collections import defaultdict
from datetime import datetime
import time
import json
from pathlib import Path

THRESHOLD = 10
TIME_WINDOW = 60
INTERFACE = "ens33"
LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "alerts.jsonl"

port_activity = defaultdict(dict)
def save_alert(source, destination, ports_scanned):
    alert = {
        "timestamp": datetime.now().isoformat(),
        "type": "Possible TCP Port Scan",
        "source_ip": source,
        "destination_ip": destination,
        "ports_scanned": ports_scanned,
        "severity": "Medium"
    }

    with LOG_FILE.open("a") as file:
        file.write(json.dumps(alert) + "\n")

def detect_packet(packet):
    if IP not in packet or TCP not in packet:
        return

    tcp = packet[TCP]

    if tcp.flags & 0x02 and not tcp.flags & 0x10:
        source = packet[IP].src
        destination = packet[IP].dst
        port = tcp.dport
        now = time.monotonic()

        key = (source, destination)
        ports = port_activity[key]

        for old_port in list(ports):
            if now - ports[old_port] > TIME_WINDOW:
                del ports[old_port]

        previous_count = len(ports)
        ports[port] = now

        if previous_count < THRESHOLD <= len(ports):
            print("\n[ALERT] Possible TCP Port Scan")
            print("Time:", datetime.now())
            print("Source IP:", source)
            print("Destination IP:", destination)
            print("Ports Scanned:", len(ports))
            print("Severity: Medium", flush=True)
            save_alert(source, destination, len(ports))

if __name__ == "__main__":
    print("[INFO] NetSentry Live Detection Started")
    print("[INFO] Monitoring interface:", INTERFACE)

    sniff(
        iface=INTERFACE,
        filter="tcp",
        prn=detect_packet,
        store=False
    )
