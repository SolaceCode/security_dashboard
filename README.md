# Security Analysis Dashboard

## Project Overview
A lightweight, terminal-based security monitoring suite built for Ubuntu Linux.
Monitors authentication logs and network connections in real-time to detect 
intrusion attempts and suspicious activity.

## Skills Demonstrated
- Python scripting (log parsing, regex, subprocess management)
- Linux system administration
- Security concepts: brute-force detection, network monitoring, IDS logic
- Real-time data visualisation using Rich TUI library
- systemd service deployment

## Components
1. **Auth Log Parser** — Detects failed SSH login attempts, classifies threat levels
2. **Network Monitor** — Displays active connections, flags suspicious ports/processes
3. **Master Dashboard** — Unified auto-refreshing view, <200MB RAM usage

## Industry Context
This project mirrors the core functionality of enterprise SIEM tools including:
- Splunk Enterprise Security
- IBM QRadar  
- Elastic SIEM (ELK Stack)

## Screenshots
![Installed Dependencies](docs/01_dependencies_installed.png)
![Auth log sample](docs/02_auth_log_sample.png)
![Project structure](docs/03_project_structure.png)
![Auth parser output](docs/04_auth_parser_output.png)
![Simulated attack evidence](docs/05_simulated_attack_evidence.png)
![Network monitor output](docs/06_network_monitor_output.png)
![Live dashboard](docs/07_master_dashboard_live.png)
![Security dashboard network monitor section](docs/08_security_dashboard_network_monitor.png)
![Service running autonomously on startup](docs/09_service_running.png)

## How to Run
```bash
sudo python3 scripts/auth_parser.py      # Auth analysis
sudo python3 scripts/network_monitor.py  # Network monitor  
sudo python3 scripts/dashboard.py        # Full dashboard
---

 Complete documentation checklist:

| # | File Name | What It Shows |
|---|-----------|---------------|
| 01 | `01_dependencies_installed.png` | pip3 list showing rich, psutil, requests |
| 02 | `02_auth_log_sample.png` | Raw tail of auth.log |
| 03 | `03_project_structure.png` | ls -la of your project folder |
| 04 | `04_auth_parser_output.png` | Auth parser dashboard output |
| 05 | `05_simulated_attack_evidence.png` | Grep showing simulated failed logins |
| 06 | `06_network_monitor_output.png` | Network connections table |
| 07 | `07_master_dashboard_live.png` | Full combined dashboard running |
| 08 | `08_service_running.png` | systemctl status showing active service |

---


"""
Project: Custom Security Analysis Dashboard
Author: Solace Ngugi
Date: 21-02-2025
Notion: https://www.notion.so/Custom-Security-Analysis-Dashboard-2ed5a659188680a59471d30b5b9657bd
"""
