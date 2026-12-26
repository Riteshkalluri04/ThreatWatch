import os
import hashlib
import json

folder = "logs"
baseline_file = "logs/file_hashes.json"

print("===== ThreatWatch File Integrity Monitor =====")

current_hashes = {}

for filename in os.listdir(folder):
    filepath = os.path.join(folder, filename)

    if os.path.isfile(filepath) and filename != "file_hashes.json":
        with open(filepath, "rb") as file:
            file_hash = hashlib.sha256(file.read()).hexdigest()

        current_hashes[filename] = file_hash

if os.path.exists(baseline_file):
    with open(baseline_file, "r", encoding="utf-8") as file:
        old_hashes = json.load(file)

    for filename, file_hash in current_hashes.items():
        if filename not in old_hashes:
            print(f"NEW FILE: {filename}")
        elif old_hashes[filename] != file_hash:
            print(f"MODIFIED FILE: {filename}")

    for filename in old_hashes:
        if filename not in current_hashes:
            print(f"DELETED FILE: {filename}")

    print("\nIntegrity check completed.")

else:
    print("Creating initial baseline...")

with open(baseline_file, "w", encoding="utf-8") as file:
    json.dump(current_hashes, file, indent=4)

print("Baseline updated.")