import subprocess

print("===== ThreatWatch Failed Login Detector =====")

result = subprocess.run(
    [
        "wevtutil", "qe", "Security",
        "/q:*[System[(EventID=4625)]]",
        "/c:20", "/rd:true", "/f:text"
    ],
    capture_output=True,
    text=True
)

if result.returncode == 0:
    if result.stdout.strip():
        print(result.stdout)

        with open("logs/failed_logins.txt", "w", encoding="utf-8") as file:
            file.write(result.stdout)

        print("\nFailed login events saved to logs/failed_logins.txt")
    else:
        print("No failed login events found.")
else:
    print("Error:", result.stderr)