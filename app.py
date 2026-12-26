
from flask import Flask, render_template
from datetime import datetime
import platform
import psutil
import socket
import json
from pathlib import Path
from detection.network_detector import detect_port_scans

app = Flask(__name__)
def load_live_alerts():
    log_file = Path(__file__).resolve().parent / "logs" / "alerts.jsonl"
    alerts = []

    if log_file.exists():
        with log_file.open("r") as file:
            for line in file:
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    return alerts[-20:][::-1]

@app.route("/")
def dashboard():
    net = psutil.net_io_counters()
    connections = []

    try:
        for conn in psutil.net_connections(kind="inet")[:30]:
            local = (
                f"{conn.laddr.ip}:{conn.laddr.port}"
                if conn.laddr else "N/A"
            )

            remote = (
                f"{conn.raddr.ip}:{conn.raddr.port}"
                if conn.raddr else "N/A"
            )

            protocol = (
                "TCP" if conn.type == socket.SOCK_STREAM
                else "UDP" if conn.type == socket.SOCK_DGRAM
                else "OTHER"
            )

            connections.append({
                "protocol": protocol,
                "local": local,
                "remote": remote,
                "status": conn.status or "N/A",
                "pid": conn.pid or "N/A"
            })

    except psutil.AccessDenied:
        print("Permission denied while collecting connections")

    alerts = detect_port_scans("evidence/network_capture.pcap")

    stats = {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "cpu": psutil.cpu_percent(interval=1),
        "memory": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "network_sent": round(net.bytes_sent / (1024 * 1024), 2),
        "network_recv": round(net.bytes_recv / (1024 * 1024), 2),
        "connections": connections,
        "alerts": alerts,
        "live_alerts": load_live_alerts(),
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    return render_template("index.html", stats=stats)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
