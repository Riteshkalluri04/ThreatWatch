import platform
import subprocess

print("===== Windows Information =====")

print("Windows Release:", platform.release())
print("Windows Version:", platform.version())

result = subprocess.run(
    ["systeminfo"],
    capture_output=True,
    text=True
)

print(result.stdout)