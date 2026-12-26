import os
from datetime import datetime

print("===== ThreatWatch MITRE ATT&CK Mapping =====")

mitre_techniques = [
    {
        "event": "Multiple Failed Login Attempts",
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access"
    },
    {
        "event": "Successful Login",
        "technique_id": "T1078",
        "technique": "Valid Accounts",
        "tactic": "Initial Access"
    },
    {
        "event": "PowerShell Activity",
        "technique_id": "T1059.001",
        "technique": "PowerShell",
        "tactic": "Execution"
    }
]

report = "THREATWATCH - MITRE ATT&CK MAPPING\n"
report += f"Generated: {datetime.now()}\n"
report += "=" * 50 + "\n"

for item in mitre_techniques:
    report += f"\nEvent: {item['event']}\n"
    report += f"Technique ID: {item['technique_id']}\n"
    report += f"Technique: {item['technique']}\n"
    report += f"Tactic: {item['tactic']}\n"
    report += "-" * 45 + "\n"

print(report)

os.makedirs("reports", exist_ok=True)

with open("reports/mitre_mapping.txt", "w", encoding="utf-8") as file:
    file.write(report)

print("MITRE mapping saved to reports/mitre_mapping.txt")