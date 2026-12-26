import subprocess

print("===== ThreatWatch PowerShell Activity Monitor =====")

result = subprocess.run(
    [
        "wevtutil",
        "qe",
        "Microsoft-Windows-PowerShell/Operational",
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

        with open("logs/powershell_activity.txt", "w", encoding="utf-8") as file:
            file.write(result.stdout)

        print("\nPowerShell activity saved to logs/powershell_activity.txt")
    else:
        print("No PowerShell activity found.")
else:
    print("Error:", result.stderr)