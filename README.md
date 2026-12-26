# NetSentry
### Real-Time Network Security Monitoring and Threat Detection

## Project Overview

NetSentry is a Python-based cybersecurity monitoring platform developed to simulate fundamental Security Operations Center (SOC) activities in a controlled virtual lab environment.

The project combines system monitoring, network traffic analysis, automated threat detection and security alert logging into a centralized web dashboard.

## Key Features

- Real-time system resource monitoring
- CPU, memory and disk utilization monitoring
- Live network connection monitoring
- Automated TCP port scan detection
- Offline PCAP analysis
- Real-time security alert dashboard
- JSON-based security event logging
- Source and destination IP identification
- Security alert severity classification
- Automatic dashboard refresh

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend and detection logic |
| Flask | Web dashboard |
| Scapy | Packet analysis and threat detection |
| Psutil | System and network monitoring |
| HTML, CSS, JavaScript | Dashboard interface |
| Wireshark and TShark | Network traffic investigation |
| Nmap | Controlled security testing |
| Ubuntu | Monitoring and detection system |
| Kali Linux | Security testing environment |
| VMware Workstation | Virtual cybersecurity lab |
| Git and GitHub | Version control |

## System Architecture

    Kali Linux - Security Testing
                |
         Virtual Network
                |
       Ubuntu Monitoring System
                |
        Threat Detection Engine
                |
          JSON Alert Logs
                |
         Flask SOC Dashboard

## Project Structure

    NetSentry/
    ├── app.py
    ├── detection/
    │   ├── live_detector.py
    │   └── network_detector.py
    ├── templates/
    │   └── index.html
    ├── requirements.txt
    ├── .gitignore
    └── README.md

## Security Testing and Results

NetSentry was tested within a controlled VMware virtual lab.

- Successfully monitored active network connections.
- Analyzed captured network traffic.
- Identified HTTP requests and responses.
- Detected simulated TCP port scanning activity.
- Generated medium-severity security alerts.
- Recorded security events in JSON format.
- Displayed security alerts through the web dashboard.

## Skills Demonstrated

- SOC monitoring
- Network security
- Threat detection
- Packet analysis
- Security event investigation
- Python security automation
- Linux administration
- Security logging
- Virtual lab configuration
- Git version control

## Security and Privacy

Raw packet captures, generated security logs, backup files and virtual environment files are excluded from the GitHub repository.

## Limitations

NetSentry is an educational cybersecurity prototype. Its rule-based detection may generate false positives and does not replace an enterprise SIEM or IDS.

## Disclaimer

This project is developed strictly for educational purposes and authorized cybersecurity testing within a controlled lab environment.

## Author

Rushikesh Adsule

Cybersecurity Enthusiast | Validation Engineer

Focused on Security Operations, Network Security and Threat Detection.
