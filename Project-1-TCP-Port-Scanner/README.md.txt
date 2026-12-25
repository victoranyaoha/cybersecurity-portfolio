# Python TCP Port Scanner

## Project Overview
A beginner-level TCP port scanner developed using Python's built-in socket library. The tool attempts TCP connections to ports 1–1024 on the local computer and identifies ports that accept connections.

## Objectives
- Understand TCP connections and network ports.
- Use Python sockets to perform TCP connection attempts.
- Identify open TCP ports on localhost.
- Compare the results with Nmap.

## Technologies Used
- Python 3.15.2
- Python socket library
- datetime module
- Visual Studio Code
- Nmap 7.993

## Test Environment
- Target: `127.0.0.1` (localhost)
- Port range: 1–1024
- Connection timeout: 0.5 seconds

## Execution Results
The scanner successfully examined 1,024 TCP ports and identified five open ports:

| Port | Result |
|---|---|
| 135 | Open |
| 445 | Open |
| 623 | Open |
| 902 | Open |
| 912 | Open |

The results matched the open ports identified by the Nmap comparison scan documented in the project report.

## How to Run

Make sure Python is installed, then run:

```bash
python portscanner.py
```

No third-party Python packages are required.

## Limitations
- Scans TCP ports only.
- Does not distinguish closed ports from filtered ports.
- Does not identify services running on open ports.
- Designed as a basic educational scanner.

## Project Structure

```text
Project-1-TCP-Port-Scanner/
├── README.md
├── src/
│   └── portscanner.py
├── screenshots/
│   └── python-tcp-scanner-execution.png
└── report/
    └── TCP-Port-Scanner-Project-Report.pdf
```

## Author
Cybersecurity Portfolio Project

## Ethical Use
This tool was tested against localhost only. Scan systems only when you have explicit authorization.