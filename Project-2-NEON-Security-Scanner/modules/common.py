
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit


def normalize_domain(target):
    """
    Clean and validate a website address.

    Accepts a domain name or an HTTP/HTTPS URL.
    Returns a normalised hostname.
    """

    if not isinstance(target, str):
        raise ValueError("The website address must be text.")

    target = target.strip()

    if not target:
        raise ValueError("Please enter a website address.")

    has_scheme = "://" in target

    if has_scheme:
        parsed = urlsplit(target)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
    else:
        parsed = urlsplit("//" + target)

        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("Please enter a domain or a complete URL.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Website addresses must not contain credentials.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("The website address contains an invalid port.")

    if port is not None:
        raise ValueError("Enter the hostname without a port number.")

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("A valid hostname is required.")

    hostname = hostname.rstrip(".").lower()

    # Accept valid IP addresses.
    try:
        return ip_address(hostname).compressed
    except ValueError:
        pass

    # Convert international domain names to ASCII.
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("The domain name is invalid.")

    if len(hostname) > 253:
        raise ValueError("The domain name is too long.")

    # Validate individual domain labels.
    for label in hostname.split("."):
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(c.isalnum() or c == "-" for c in label)
        ):
            raise ValueError("The domain name is invalid.")

    return hostname


def make_finding(
    check,
    status,
    severity,
    title,
    details,
    recommendation=None,
    evidence=None
):
    """
    Create a standardised security finding.
    """

    # Accepted finding statuses.
    valid_statuses = (
        "pass",
        "info",
        "warning",
        "fail",
        "error"
    )

    # Accepted severity levels.
    valid_severities = (
        "info",
        "low",
        "medium",
        "high",
        "critical"
    )

    if status not in valid_statuses:
        raise ValueError("Invalid finding status.")

    if severity not in valid_severities:
        raise ValueError("Invalid severity level.")

    return {
        "check": check,
        "status": status,
        "severity": severity,
        "title": title,
        "details": details,
        "recommendation": recommendation,
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
