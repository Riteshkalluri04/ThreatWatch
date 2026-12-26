import subprocess

print("===== ThreatWatch Successful Login Detector =====")

result = subprocess.run(
    [
        "wevtutil",
        "qe",
        "Security",
        "/q:*[System[(EventID=4624)]]",
        "/c:20",
        "/rd:true",
        "/f:text"
    ],
    capture_output=True,
    text=True
)

if result.returncode == 0:
    if result.stdout.strip():
        print(result.stdout)

        with open("logs/successful_logins.txt", "w", encoding="utf-8") as file:
            file.write(result.stdout)

        print("\nSuccessful login events saved to logs/successful_logins.txt")
    else:
        print("No successful login events found.")
else:
    print("Error:", result.stderr)