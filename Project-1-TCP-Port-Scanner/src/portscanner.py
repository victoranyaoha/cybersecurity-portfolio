
import socket
from datetime import datetime

# Target: Your own computer
target = "127.0.0.1"

# Ports to examine
start_port = 1
end_port = 1024

# Set connection timeout
timeout = 0.5

print("=" * 50)
print("     PYTHON TCP PORT SCANNER")
print("=" * 50)

print(f"Target IP Address: {target}")
print(f"Scanning ports: {start_port} - {end_port}")
print(f"Scan started: {datetime.now()}")
print("-" * 50)

open_ports = []

# Examine each port
for port in range(start_port, end_port + 1):

    # Create a TCP socket
    scanner = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # Set timeout
    scanner.settimeout(timeout)

    # Attempt connection
    result = scanner.connect_ex((target, port))

    # Check connection result
    if result == 0:
        print(f"[OPEN] Port {port}")
        open_ports.append(port)

    # Close socket
    scanner.close()

print("-" * 50)
print("SCAN COMPLETED")

print(f"Total ports examined: {end_port - start_port + 1}")
print(f"Open ports found: {len(open_ports)}")
print(f"Open ports: {open_ports}")

print(f"Scan finished: {datetime.now()}")
print("=" * 50)
