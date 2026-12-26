import psutil
import time

print("===== ThreatWatch Resource Monitor =====")

while True:
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent

    print(f"CPU Usage: {cpu}% | RAM Usage: {ram}%")

    time.sleep(2)