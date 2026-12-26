from datetime import datetime, timedelta, timezone
import json
import subprocess
import os

print("===== ThreatWatch Brute Force Test =====")

os.makedirs("logs", exist_ok=True)

now = datetime.now(timezone.utc)

with open("logs/test_events.jsonl", "w", encoding="utf-8") as file:
    for i in range(5):
        event = {
            "event_id": "4625",
            "record_id": str(9000 + i),
            "event_time": (now - timedelta(minutes=i)).isoformat(),
            "username": "test_user",
            "source_ip": "192.0.2.10"
        }

        file.write(json.dumps(event) + "\n")

print("Created 5 simulated failed-login events.")
print("Test data saved to logs/test_events.jsonl")