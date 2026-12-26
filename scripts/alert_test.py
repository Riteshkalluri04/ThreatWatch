from datetime import datetime, timedelta
import os

print("===== ThreatWatch Alert Test =====")

failed_logins = [
    datetime.now() - timedelta(minutes=1),
    datetime.now() - timedelta(minutes=2),
    datetime.now() - timedelta(minutes=3),
    datetime.now() - timedelta(minutes=4),
    datetime.now() - timedelta(minutes=5)
]

recent_count = len(failed_logins)

print("Failed logins in last 10 minutes:", recent_count)

os.makedirs("reports", exist_ok=True)

if recent_count >= 5:
    alert = "WARNING: Possible Brute Force Attack Detected!"
else:
    alert = "No alert generated."

print(alert)

with open("reports/alert_test_report.txt", "w", encoding="utf-8") as file:
    file.write("THREATWATCH - ALERT TEST REPORT\n")
    file.write(f"Generated: {datetime.now()}\n")
    file.write(f"Failed logins: {recent_count}\n")
    file.write(f"Result: {alert}\n")

print("Test report saved to reports/alert_test_report.txt")