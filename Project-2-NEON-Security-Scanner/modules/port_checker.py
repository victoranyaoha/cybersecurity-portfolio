
import socket

from modules.common import normalize_domain, make_finding
from modules.http_client import resolve_public_ips


# Common ports NEON will examine.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    8080: "Alternative HTTP",
    8443: "Alternative HTTPS"
}


def check_open_ports(target, timeout=1):
    """
    Check selected common TCP ports on a public server.

    Returns standardised security findings.
    """

    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("Timeout must be a positive number.")

    if timeout > 10:
        raise ValueError("Timeout cannot exceed 10 seconds.")

    hostname = normalize_domain(target)

    # Resolve and validate public IP addresses.
    validated_ips = resolve_public_ips(hostname)

    findings = []

    # Examine each selected port.
    for port, service in COMMON_PORTS.items():

        is_open = False
        connected_ip = None

        # Try only the IP addresses already validated.
        for ip_address in validated_ips:

            try:
                with socket.create_connection(
                    (ip_address, port),
                    timeout=timeout
                ):
                    is_open = True
                    connected_ip = ip_address
                    break

            except (OSError, socket.timeout):
                continue

        if is_open:
            findings.append(make_finding(
                check="Port Security",
                status="info",
                severity="info",
                title=f"Port {port} Accessible - {service}",
                details=(
                    f"TCP port {port} ({service}) accepted "
                    f"a connection on {connected_ip}."
                ),
                recommendation=(
                    "Confirm that this service is required, "
                    "properly secured and restricted to "
                    "authorised users. An accessible port "
                    "does not automatically indicate a vulnerability."
                ),
                evidence={
                    "port": port,
                    "service": service,
                    "ip_address": connected_ip
                }
            ))

        else:
            findings.append(make_finding(
                check="Port Security",
                status="pass",
                severity="info",
                title=f"Port {port} Not Accessible - {service}",
                details=(
                    f"TCP port {port} ({service}) did not "
                    "accept a connection during this check."
                ),
                evidence={
                    "port": port,
                    "service": service
                }
            ))

    return findings
