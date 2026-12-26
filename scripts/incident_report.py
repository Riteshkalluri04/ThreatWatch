from datetime import datetime
import os

print("===== ThreatWatch Incident Report =====")

failed_file = "logs/failed_logins.txt"
alert_file = "logs/security_alerts.txt"

failed_count = 0
alerts = "No alerts generated."

if os.path.exists(failed_file):
    with open(failed_file, "r", encoding="utf-8") as file:
        failed_count = file.read().count("Event ID: 4625")

if os.path.exists(alert_file):
    with open(alert_file, "r", encoding="utf-8") as file:
        alerts = file.read()

report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

report = f"""
THREATWATCH - SECURITY INCIDENT REPORT

Report Generated: {report_time}

1. INCIDENT SUMMARY
Failed Login Events: {failed_count}

2. SECURITY ALERTS
{alerts}

3. INVESTIGATION STATUS
Pending analyst review.

4. RECOMMENDATION
Review failed login events and investigate
unknown accounts or suspicious source addresses.
"""

os.makedirs("reports", exist_ok=True)

with open("reports/incident_report.txt", "w", encoding="utf-8") as file:
    file.write(report)

print(report)
print("Report saved to reports/incident_report.txt")