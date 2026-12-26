
import subprocess

print("===== ThreatWatch Security Event Collector =====")

result = subprocess.run(
    ["wevtutil", "qe", "Security", "/c:10", "/rd:true", "/f:text"],
    capture_output=True,
    text=True
)

if result.returncode == 0:
    print(result.stdout)
else:
    print("Error:", result.stderr)
