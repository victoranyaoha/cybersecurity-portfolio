
from modules.common import normalize_domain, make_finding

from modules.dns_checker import (
    query_dns_records,
    check_spf_record,
    check_dmarc_record
)

from modules.http_client import resolve_public_ips

def check_mx_configuration(target):
    """
    Examine the domain's MX records and
    verify that their destinations resolve
    to public IP addresses.
    """

    domain = normalize_domain(target)

    mx_records = query_dns_records(
        domain,
        "MX"
    )

    findings = []

    # Check whether MX records exist.
    if not mx_records:

        findings.append(make_finding(
            check="Email Security",
            status="warning",
            severity="medium",
            title="MX Records Missing",
            details="No mail exchange records were detected.",
            recommendation="If the domain receives email, configure valid MX records."
        ))

        return findings

    # Examine each MX record.
    for record in mx_records:

        parts = record.split()

        if len(parts) != 2:
            findings.append(make_finding(
                check="Email Security",
                status="warning",
                severity="medium",
                title="Unrecognised MX Record Format",
                details=f"The MX record could not be interpreted: {record}",
                evidence=record
            ))
            continue

        priority = parts[0]
        mail_server = parts[1].rstrip(".")

        # Handle Null MX.
        if mail_server == ".":
            findings.append(make_finding(
                check="Email Security",
                status="pass",
                severity="info",
                title="Null MX Record Configured",
                details="The domain explicitly indicates that it does not receive email.",
                evidence=record
            ))
            continue

        # Check whether the mail server resolves.
        try:
            addresses = resolve_public_ips(mail_server)

            findings.append(make_finding(
                check="Email Security",
                status="pass",
                severity="info",
                title="Mail Server Destination Validated",
                details=(
                    f"Mail server {mail_server} resolves "
                    "to validated public IP addresses."
                ),
                evidence={
                    "priority": priority,
                    "mail_server": mail_server,
                    "ip_addresses": addresses
                }
            ))

        except (ValueError, OSError) as error:

            findings.append(make_finding(
                check="Email Security",
                status="warning",
                severity="high",
                title="Mail Server Destination Could Not Be Validated",
                details=f"Could not validate {mail_server}: {error}",
                recommendation="Check the MX destination and its DNS configuration.",
                evidence=record
            ))

    return findings

def check_mta_sts(domain):
    """
    Check whether the domain publishes
    an MTA-STS DNS TXT record.
    """

    domain = normalize_domain(domain)

    record_name = "_mta-sts." + domain

    records = query_dns_records(
        record_name,
        "TXT"
    )

    matching_records = [
        record for record in records
        if record.lower().startswith("v=sts1")
    ]

    if not matching_records:
        return make_finding(
            check="Email Security",
            status="warning",
            severity="medium",
            title="MTA-STS Record Missing",
            details="No valid MTA-STS version identifier was detected.",
            recommendation="Consider publishing an MTA-STS DNS record and a corresponding HTTPS policy."
        )

    if len(matching_records) > 1:
        return make_finding(
            check="Email Security",
            status="warning",
            severity="medium",
            title="Multiple MTA-STS Records Detected",
            details="More than one MTA-STS version record was found.",
            recommendation="Review the DNS configuration and publish one valid MTA-STS record.",
            evidence=matching_records
        )

    return make_finding(
        check="Email Security",
        status="pass",
        severity="info",
        title="MTA-STS Record Detected",
        details="The domain publishes an MTA-STS DNS record.",
        recommendation="Verify that the corresponding HTTPS policy is available and correctly configured.",
        evidence=matching_records[0]
    )

def check_tls_reporting(domain):
    """
    Check whether the domain publishes
    a TLS Reporting DNS TXT record.
    """

    domain = normalize_domain(domain)

    record_name = "_smtp._tls." + domain

    records = query_dns_records(
        record_name,
        "TXT"
    )

    matching_records = [
        record for record in records
        if record.lower().startswith("v=tlsrptv1")
    ]

    if not matching_records:
        return make_finding(
            check="Email Security",
            status="warning",
            severity="low",
            title="TLS-RPT Record Missing",
            details="No TLS Reporting DNS record was detected.",
            recommendation="Consider publishing a TLS-RPT record to receive email transport security reports."
        )

    if len(matching_records) > 1:
        return make_finding(
            check="Email Security",
            status="warning",
            severity="medium",
            title="Multiple TLS-RPT Records Detected",
            details="More than one TLS Reporting record was found.",
            recommendation="Review the DNS configuration and publish one valid TLS-RPT record.",
            evidence=matching_records
        )

    return make_finding(
        check="Email Security",
        status="pass",
        severity="info",
        title="TLS Reporting Record Detected",
        details="The domain publishes a TLS Reporting DNS record.",
        recommendation="Verify that the reporting destination is valid and monitored.",
        evidence=matching_records[0]
    )

def check_email_security(target):
    """
    Perform a complete email security assessment.

    Checks:
    1. MX configuration
    2. SPF policy
    3. DMARC policy
    4. MTA-STS configuration
    5. TLS-RPT configuration
    """

    domain = normalize_domain(target)

    findings = []

    # 1. Check MX configuration.
    mx_findings = check_mx_configuration(domain)

    findings.extend(mx_findings)

    # 2. Retrieve TXT records.
    txt_records = query_dns_records(
        domain,
        "TXT"
    )

    # 3. Check SPF configuration.
    spf_finding = check_spf_record(txt_records)

    findings.append(spf_finding)

    # 4. Check DMARC configuration.
    dmarc_finding = check_dmarc_record(domain)

    findings.append(dmarc_finding)

    # 5. Check MTA-STS configuration.
    mta_sts_finding = check_mta_sts(domain)

    findings.append(mta_sts_finding)

    # 6. Check TLS-RPT configuration.
    tls_rpt_finding = check_tls_reporting(domain)

    findings.append(tls_rpt_finding)

    return findings
