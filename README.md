# 🛡️ ThreatWatch – Windows Security Operations Center (SOC)

## Project Overview

ThreatWatch is a Python-based mini SOC platform that monitors Windows security events, detects potentially suspicious activities, generates security alerts and provides an interactive Streamlit dashboard for investigation.

## Features

- **Live Monitoring:** Collects Windows security events.
- **Authentication Monitoring:** Tracks successful and failed login attempts.
- **Brute-Force Detection:** Analyses repeated failed login attempts.
- **PowerShell Analysis:** Monitors recorded PowerShell activities.
- **Network Intelligence:** Displays collected network activity records.
- **Threat Hunting:** Searches and investigates security events.
- **MITRE ATT&CK Mapping:** Maps lab scenarios to known attack techniques.
- **Incident Management:** Provides incident and investigation reports.
- **SOC Dashboard:** Displays security events, alerts and monitoring status.

## Technologies Used

- Python
- Streamlit
- Pandas
- Windows Event Logs
- Python-Evtx
- JSON / JSONL
- MITRE ATT&CK

## Project Structure

```text
ThreatWatch/
├── dashboard/
│   └── app.py
├── scripts/
│   ├── live_collector.py
│   └── live_detection_engine.py
├── reports/
└── requirements.txt
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Riteshkalluri04/ThreatWatch.git
cd ThreatWatch
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running the Project

Run each component in a separate PowerShell window.

**1. Live Event Collector**

```powershell
python scripts\live_collector.py
```

**2. Detection Engine**

```powershell
python scripts\live_detection_engine.py
```

**3. Streamlit Dashboard**

```powershell
streamlit run dashboard\app.py
```

## Project Objective

To develop a mini Security Operations Center that helps monitor Windows activities, identify suspicious behaviour and understand security event investigation and incident response.

## Disclaimer

This project is developed for educational and cybersecurity lab purposes. Detection alerts indicate potentially suspicious activity and require further investigation.
