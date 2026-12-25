
from modules.common import make_finding


def check_security_headers(response):
    """
    Examine HTTP response headers and identify
    missing or potentially weak security configurations.

    Accepts the response dictionary returned by safe_http_get().
    Returns a list of standardised security findings.
    """

    findings = []

    # Convert header names to lowercase for easier comparison.
    headers = {
        str(name).lower(): str(value).strip()
        for name, value in response.get("headers", {}).items()
    }

    scheme = response.get("url", "").split(":", 1)[0].lower()

    # 1. Content-Security-Policy
    csp = headers.get("content-security-policy")

    if not csp:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="medium",
            title="Missing Content-Security-Policy",
            details="The website does not provide a Content-Security-Policy header.",
            recommendation="Configure a Content-Security-Policy appropriate for the website."
        ))
    else:
        findings.append(make_finding(
            check="HTTP Headers",
            status="pass",
            severity="info",
            title="Content-Security-Policy Present",
            details="The website provides a Content-Security-Policy header.",
            evidence=csp
        ))

    # 2. Strict-Transport-Security
    hsts = headers.get("strict-transport-security")

    if scheme != "https":
        findings.append(make_finding(
            check="HTTP Headers",
            status="error",
            severity="info",
            title="HSTS Not Assessed",
            details="HSTS should be evaluated over an HTTPS connection.",
            recommendation="Assess the website using HTTPS."
        ))

    elif not hsts:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="high",
            title="Missing Strict-Transport-Security",
            details="The HTTPS response does not include the HSTS header.",
            recommendation="Configure Strict-Transport-Security with an appropriate max-age."
        ))

    else:
        max_age = 0

        for directive in hsts.split(";"):
            directive = directive.strip()

            if directive.lower().startswith("max-age="):
                try:
                    max_age = int(directive.split("=", 1)[1])
                except ValueError:
                    max_age = 0

        if max_age > 0:
            findings.append(make_finding(
                check="HTTP Headers",
                status="pass",
                severity="info",
                title="HSTS Configured",
                details="The website provides HSTS with a positive max-age.",
                evidence=hsts
            ))
        else:
            findings.append(make_finding(
                check="HTTP Headers",
                status="warning",
                severity="high",
                title="Weak HSTS Configuration",
                details="The HSTS header is missing a valid positive max-age.",
                recommendation="Configure HSTS with a valid positive max-age.",
                evidence=hsts
            ))

    # 3. X-Frame-Options
    x_frame = headers.get("x-frame-options", "").upper()

    # CSP frame-ancestors is a modern alternative to X-Frame-Options.
    has_frame_ancestors = bool(
        csp and "frame-ancestors" in csp.lower()
    )

    if x_frame in ("DENY", "SAMEORIGIN") or has_frame_ancestors:
        findings.append(make_finding(
            check="HTTP Headers",
            status="pass",
            severity="info",
            title="Frame Protection Configured",
            details="The website provides a recognised frame protection policy.",
            evidence=x_frame or "Content-Security-Policy frame-ancestors"
        ))
    else:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="medium",
            title="Missing Frame Protection",
            details="No recognised X-Frame-Options or CSP frame-ancestors policy was detected.",
            recommendation="Configure X-Frame-Options or an appropriate CSP frame-ancestors directive."
        ))

    # 4. X-Content-Type-Options
    content_type = headers.get("x-content-type-options", "").lower()

    if content_type == "nosniff":
        findings.append(make_finding(
            check="HTTP Headers",
            status="pass",
            severity="info",
            title="MIME Sniffing Protection Enabled",
            details="The website uses the nosniff directive.",
            evidence=content_type
        ))
    else:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="low",
            title="Missing or Weak X-Content-Type-Options",
            details="The website does not provide the expected nosniff directive.",
            recommendation="Configure X-Content-Type-Options: nosniff.",
            evidence=content_type or None
        ))

    # 5. Referrer-Policy
    referrer = headers.get("referrer-policy", "").lower()

    valid_referrer_policies = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url"
    }

    if referrer in valid_referrer_policies:
        findings.append(make_finding(
            check="HTTP Headers",
            status="pass",
            severity="info",
            title="Referrer-Policy Present",
            details="The website provides a recognised Referrer-Policy value.",
            evidence=referrer
        ))
    else:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="low",
            title="Missing or Unrecognised Referrer-Policy",
            details="A recognised Referrer-Policy was not detected.",
            recommendation="Consider using strict-origin-when-cross-origin or no-referrer."
        ))

    # 6. Permissions-Policy
    permissions = headers.get("permissions-policy")

    if permissions:
        findings.append(make_finding(
            check="HTTP Headers",
            status="pass",
            severity="info",
            title="Permissions-Policy Present",
            details="The website provides a Permissions-Policy header.",
            evidence=permissions
        ))
    else:
        findings.append(make_finding(
            check="HTTP Headers",
            status="warning",
            severity="low",
            title="Missing Permissions-Policy",
            details="The website does not provide a Permissions-Policy header.",
            recommendation="Configure Permissions-Policy to restrict unnecessary browser features."
        ))

    return findings
