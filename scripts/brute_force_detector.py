
import json
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

print("===== ThreatWatch Brute Force Detector =====")

# Use simulated test data for this test
LOG_FILE = "logs/test_events.jsonl"
ALERT_FILE = "logs/test_security_alerts.txt"

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=10)

failed_attempts = defaultdict(list)

if not os.path.exists(LOG_FILE):
    print("Test event file not found.")
    raise SystemExit

with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line in file:
        try:
            event = json.loads(line)

            if str(event.get("event_id")) != "4625":
                continue

            event_time = datetime.fromisoformat(
                event["event_time"].replace("Z", "+00:00")
            )

            username = event.get("username", "Unknown")
            source_ip = event.get("source_ip", "N/A")

            key = (username, source_ip)
            failed_attempts[key].append(event_time)

        except (json.JSONDecodeError, ValueError, KeyError, AttributeError):
            continue

now = datetime.now(timezone.utc)
alerts = []

for (username, source_ip), timestamps in failed_attempts.items():

    recent = [
        timestamp for timestamp in timestamps
        if timedelta(0) <= now - timestamp <= TIME_WINDOW
    ]

    if len(recent) >= THRESHOLD:
        alerts.append(
            f"WARNING: Possible brute-force activity!\n"
            f"Username: {username}\n"
            f"Source IP: {source_ip}\n"
            f"Failed Attempts: {len(recent)}\n"
            f"Time Window: 10 minutes\n"
            + "-" * 45
        )

os.makedirs("logs", exist_ok=True)

with open(ALERT_FILE, "w", encoding="utf-8") as file:
    if alerts:
        for alert in alerts:
            print("\n" + alert)
            file.write(alert + "\n")
    else:
        print("No brute-force activity detected.")
        file.write("No brute-force activity detected.\n")

print("\nDetection completed.")
print("Alert report:", ALERT_FILE)
