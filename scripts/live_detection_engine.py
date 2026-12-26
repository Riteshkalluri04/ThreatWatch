import json
import os
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(BASE, "logs", "live_security_events.jsonl")
ALERT = os.path.join(BASE, "logs", "security_alerts.txt")

attempts = defaultdict(list)
seen = set()
alerted = set()

print("===== ThreatWatch Live Detection Engine =====")

def detect(line):
    try:
        event = json.loads(line)

        if str(event.get("event_id")) != "4625":
            return

        record = str(event.get("record_id", ""))
        if record and record in seen:
            return
        seen.add(record)

        timestamp = datetime.fromisoformat(
            event["event_time"].replace("Z", "+00:00")
        )
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        user = event.get("username", "Unknown")
        ip = event.get("source_ip", "Unknown")
        key = (user, ip)

        now = datetime.now(timezone.utc)
        attempts[key] = [
            t for t in attempts[key]
            if timedelta(0) <= now - t <= timedelta(minutes=10)
        ]
        attempts[key].append(timestamp)

        if len(attempts[key]) >= 5 and key not in alerted:
            alerted.add(key)

            message = (
                "WARNING: POSSIBLE BRUTE-FORCE ATTACK\n"
                f"Username: {user}\n"
                f"Source IP: {ip}\n"
                f"Failed attempts: {len(attempts[key])}\n"
                "Severity: HIGH\n"
            )

            print(message)

            with open(ALERT, "w", encoding="utf-8") as f:
                f.write(message)

    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        pass


if not os.path.exists(LOG):
    print("Live event log not found.")
    raise SystemExit

print("Loading existing events...")

with open(LOG, "r", encoding="utf-8") as f:
    for line in f:
        detect(line)
    position = f.tell()

print("Monitoring new failed logins...")
print("Press CTRL+C to stop.")

try:
    while True:
        size = os.path.getsize(LOG)

        if size < position:
            position = 0

        if size > position:
            with open(LOG, "r", encoding="utf-8") as f:
                f.seek(position)
                for line in f:
                    if line.endswith("\n"):
                        detect(line)
                position = f.tell()

        time.sleep(2)

except KeyboardInterrupt:
    print("\nDetection engine stopped.")