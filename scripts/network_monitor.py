import psutil

print("===== ThreatWatch Network Monitor =====")

connections = psutil.net_connections(kind="inet")

with open("logs/network_activity.txt", "w", encoding="utf-8") as file:

    for connection in connections:
        if connection.raddr:
            details = (
                f"Local Address: {connection.laddr}\n"
                f"Remote Address: {connection.raddr}\n"
                f"Status: {connection.status}\n"
                f"Process ID: {connection.pid}\n"
                + "-" * 50 + "\n"
            )

            print(details)
            file.write(details)

print("\nNetwork activity saved to logs/network_activity.txt")