import platform
import os

print("===== ThreatWatch System Information =====")

print("Operating System:", platform.system())
print("OS Version:", platform.version())
print("Computer Name:", platform.node())
print("Processor:", platform.processor())
print("Python Version:", platform.python_version())
print("CPU Cores:", os.cpu_count())