
import subprocess
import os
import time
import xml.etree.ElementTree as ET
import json
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")

LOG_FILE = os.path.join(LOG_DIR, "live_security_events.jsonl")
HEARTBEAT_FILE = os.path.join(LOG_DIR, "collector_heartbeat.json")

POLL_INTERVAL = 10
EVENT_LIMIT = 500

os.makedirs(LOG_DIR, exist_ok=True)

QUERY = "*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=4672)]]"

seen_events = set()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_existing_events():
    """Prevent duplicate events when the collector restarts."""
    if not os.path.exists(LOG_FILE):
        return

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    data = json.loads(line)
                    event_id = str(data.get("event_id", ""))
                    record_id = str(data.get("record_id", ""))

                    if event_id and record_id:
                        seen_events.add(f"{event_id}:{record_id}")

                except json.JSONDecodeError:
                    continue

    except OSError as error:
        print("Could not load existing events:", error)


def parse_event(event):
    system = event.find("{*}System")

    if system is None:
        return None

    event_id = system.findtext("{*}EventID")
    record_id = system.findtext("{*}EventRecordID")
    timestamp = system.find("{*}TimeCreated")

    if not event_id or not record_id:
        return None

    details = {}

    for item in event.findall(".//{*}EventData/{*}Data"):
        details[item.attrib.get("Name", "Unknown")] = item.text or ""

    return {
        "collected_at": utc_now(),
        "event_id": str(event_id),
        "record_id": str(record_id),
        "event_time": (
            timestamp.attrib.get("SystemTime", "")
            if timestamp is not None else ""
        ),
        "username": (
            details.get("TargetUserName")
            or details.get("SubjectUserName")
            or "N/A"
        ),
        "source_ip": details.get("IpAddress", "N/A"),
        "process_name": (
            details.get("NewProcessName")
            or details.get("ProcessName")
            or "N/A"
        ),
        "details": details
    }


def write_heartbeat(status, new_events=0, error=None):
    """Write the latest successful collection status."""
    heartbeat = {
        "status": status,
        "last_successful_poll": utc_now(),
        "last_new_events": new_events,
        "poll_interval_seconds": POLL_INTERVAL,
        "error": error
    }

    temp_file = HEARTBEAT_FILE + ".tmp"

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(heartbeat, file, indent=4)

    os.replace(temp_file, HEARTBEAT_FILE)


print("===== ThreatWatch Advanced Live Collector =====")
print("Monitoring Windows Security Events...")
print("Heartbeat file enabled.")
print(f"Polling interval: {POLL_INTERVAL} seconds")
print("Press CTRL+C to stop.")

load_existing_events()

print(f"Existing event IDs loaded: {len(seen_events)}")

# Ensure the event log exists before collection starts.
if not os.path.exists(LOG_FILE):
    open(LOG_FILE, "a", encoding="utf-8").close()


while True:
    try:
        result = subprocess.run(
            [
                "wevtutil", "qe", "Security",
                "/q:" + QUERY,
                "/c:" + str(EVENT_LIMIT),
                "/rd:true",
                "/f:xml"
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30
        )

        if result.returncode != 0:
            error_message = result.stderr.strip() or "Windows event query failed"
            print("Collection error:", error_message)
            time.sleep(POLL_INTERVAL)
            continue

        root = ET.fromstring("<Events>" + result.stdout + "</Events>")
        new_count = 0

        with open(LOG_FILE, "a", encoding="utf-8") as file:
            for event in root:
                data = parse_event(event)

                if not data:
                    continue

                event_key = f"{data['event_id']}:{data['record_id']}"

                if event_key in seen_events:
                    continue

                seen_events.add(event_key)
                file.write(json.dumps(data) + "\n")
                new_count += 1

        # Update the heartbeat only after a successful collection.
        write_heartbeat("running", new_count)

        # Retain compatibility with the existing dashboard health check.
        os.utime(LOG_FILE, None)

        print(
            f"[{datetime.now():%H:%M:%S}] "
            f"Collection successful | "
            f"New events: {new_count} | "
            f"Heartbeat: OK"
        )

        time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\nThreatWatch collector stopped.")
        break

    except subprocess.TimeoutExpired:
        print("Collection error: Windows event query timed out.")
        time.sleep(POLL_INTERVAL)

    except Exception as error:
        print("Collector error:", error)
        time.sleep(POLL_INTERVAL)
