
import subprocess
import re
import os
from datetime import datetime, timedelta

print("===== ThreatWatch Real Security Alert Generator =====")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")
ALERT_FILE = os.path.join(LOG_DIR, "security_alerts.txt")

os.makedirs(LOG_DIR, exist_ok=True)

QUERY = "*[System[(EventID=4625)]]"

result = subprocess.run(
    [
        "wevtutil", "qe", "Security",
        f"/q:{QUERY}",
        "/c:500",
        "/rd:true",
        "/f:xml"
    ],
    capture_output=True,
    text=True,
    timeout=30
)

alerts = []

if result.returncode != 0:
    print("ERROR: Could not read Windows Security logs.")
    print(result.stderr)

else:
    events = re.findall(
        r"<Event\b.*?</Event>",
        result.stdout,
        re.DOTALL
    )

    print("Failed login events collected:", len(events))

    now = datetime.now().astimezone()
    cutoff = now - timedelta(minutes=10)

    recent_events = []

    for event in events:
        time_match = re.search(
            r'SystemTime="([^"]+)"',
            event
        )

        if not time_match:
            continue

        try:
            event_time = datetime.fromisoformat(
                time_match.group(1).replace("Z", "+00:00")
            )

            if event_time >= cutoff:
                recent_events.append(event_time)

        except ValueError:
            continue

    count = len(recent_events)

    print("Failed logins in last 10 minutes:", count)

    if count >= 5:
        alerts.append(
            f"[{now.strftime('%Y-%m-%d %H:%M:%S %Z')}] "
            f"WARNING: Possible brute-force activity detected. "
            f"Failed login events: {count} in 10 minutes."
        )

    if alerts:
        with open(ALERT_FILE, "a", encoding="utf-8") as file:
            for alert in alerts:
                print(alert)
                file.write(alert + "\n")

        print("Real security alert saved.")

    else:
        print("No matching suspicious activity detected.")

print("Alert generator completed.")
