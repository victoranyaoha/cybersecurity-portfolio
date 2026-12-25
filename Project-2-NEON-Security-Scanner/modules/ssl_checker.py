
import socket
import ssl

from datetime import datetime, timezone

from modules.common import make_finding
from modules.http_client import resolve_public_ips


# Maximum time allowed for the SSL/TLS connection.
DEFAULT_TIMEOUT = 10

# Warn when a certificate has 30 days or less remaining.
EXPIRY_WARNING_DAYS = 30


def check_ssl_certificate(hostname, timeout=DEFAULT_TIMEOUT):
    """
    Inspect the SSL/TLS certificate of a website.

    Checks certificate trust, hostname verification,
    issuer and expiry date.

    Returns a list of standardised security findings.
    """

    findings = []

    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("A website hostname is required.")

    if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 60:
        raise ValueError("Timeout must be between 0 and 60 seconds.")

    hostname = hostname.strip().lower()

    # Resolve the hostname and reject unsafe IP addresses.
    try:
        validated_ips = resolve_public_ips(hostname)
    except ValueError as error:
        return [make_finding(
            check="SSL/TLS",
            status="error",
            severity="info",
            title="Certificate Check Could Not Start",
            details=str(error)
        )]

    context = ssl.create_default_context()

    last_error = None
    certificate = None

    # Try only the IP addresses already validated.
    for ip_address in validated_ips:

        raw_socket = None
        tls_socket = None

        try:
            raw_socket = socket.create_connection(
                (ip_address, 443),
                timeout=timeout
            )

            # server_hostname enables SNI and hostname verification.
            tls_socket = context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            )

            certificate = tls_socket.getpeercert()
            break

        except (OSError, ssl.SSLError) as error:
            last_error = error

        finally:
            if tls_socket is not None:
                tls_socket.close()
            elif raw_socket is not None:
                raw_socket.close()

    # If no connection produced a trusted certificate,
    # report the reason and stop.
    if certificate is None:
        if isinstance(last_error, ssl.SSLCertVerificationError):
            details = (
                "The certificate could not be verified. "
                f"Reason: {last_error}"
            )
            title = "SSL/TLS Certificate Verification Failed"
            severity = "high"
        else:
            details = (
                "NEON could not establish a verified TLS connection. "
                f"Reason: {last_error}"
            )
            title = "SSL/TLS Connection Failed"
            severity = "medium"

        return [make_finding(
            check="SSL/TLS",
            status="fail",
            severity=severity,
            title=title,
            details=details,
            recommendation=(
                "Check that the website has a valid certificate "
                "and supports HTTPS connections."
            )
        )]

    # A successful verified TLS handshake means that
    # the certificate chain and hostname were accepted.
    findings.append(make_finding(
        check="SSL/TLS",
        status="pass",
        severity="info",
        title="SSL/TLS Certificate Valid",
        details=(
            "The certificate passed the system trust checks "
            "and hostname verification."
        )
    ))

    # Extract the certificate issuer.
    issuer_parts = []

    for group in certificate.get("issuer", ()):
        for name, value in group:
            issuer_parts.append(f"{name}={value}")

    issuer = ", ".join(issuer_parts) or "Issuer information unavailable"

    findings.append(make_finding(
        check="SSL/TLS",
        status="pass",
        severity="info",
        title="Certificate Issuer Identified",
        details=f"Certificate issuer: {issuer}",
        evidence=issuer
    ))

    # Read the certificate expiry date.
    expiry_text = certificate.get("notAfter")

    if not expiry_text:
        findings.append(make_finding(
            check="SSL/TLS",
            status="error",
            severity="info",
            title="Certificate Expiry Date Unavailable",
            details="NEON could not read the certificate expiry date."
        ))
        return findings

    expiry_timestamp = ssl.cert_time_to_seconds(expiry_text)

    expiry_date = datetime.fromtimestamp(
        expiry_timestamp,
        tz=timezone.utc
    )

    current_time = datetime.now(timezone.utc)

    days_remaining = (
        expiry_date - current_time
    ).days

    # Report the certificate expiry date and remaining validity.
    if days_remaining < 0:
        findings.append(make_finding(
            check="SSL/TLS",
            status="fail",
            severity="high",
            title="SSL/TLS Certificate Expired",
            details=(
                f"The certificate expired on {expiry_date.isoformat()}."
            ),
            recommendation="Renew the SSL/TLS certificate immediately."
        ))

    elif days_remaining <= EXPIRY_WARNING_DAYS:
        findings.append(make_finding(
            check="SSL/TLS",
            status="warning",
            severity="medium",
            title="SSL/TLS Certificate Expiring Soon",
            details=(
                f"The certificate expires on {expiry_date.isoformat()}. "
                f"Approximately {days_remaining} days remain."
            ),
            recommendation="Renew the certificate before it expires."
        ))

    else:
        findings.append(make_finding(
            check="SSL/TLS",
            status="pass",
            severity="info",
            title="SSL/TLS Certificate Expiry Healthy",
            details=(
                f"The certificate expires on {expiry_date.isoformat()}. "
                f"Approximately {days_remaining} days remain."
            )
        ))

    return findings
