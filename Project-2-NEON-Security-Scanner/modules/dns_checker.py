
import dns.resolver

from modules.common import normalize_domain, make_finding


# Maximum time allowed for DNS queries.
DNS_TIMEOUT = 5

# Maximum number of seconds allowed for a DNS response.
DNS_LIFETIME = 10


def query_dns_records(domain, record_type):
    """
    Retrieve a particular DNS record from a domain.

    Example:
    query_dns_records("example.com", "MX")
    """

    resolver = dns.resolver.Resolver()

    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME

    try:
        answers = resolver.resolve(
            domain,
            record_type
        )

        return [str(answer) for answer in answers]

    except dns.resolver.NoAnswer:
        return []

    except dns.resolver.NXDOMAIN:
        return []

    except dns.resolver.NoNameservers:
        return []

    except dns.exception.Timeout:
        return []

    except dns.resolver.LifetimeTimeout:
        return []

    except dns.resolver.YXDOMAIN:
        return []

    except dns.exception.DNSException:
        return []
    
def collect_dns_records(domain):
    """
    Collect important DNS records for a domain.

    Returns a dictionary containing the records found.
    """

    domain = normalize_domain(domain)

    record_types = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT"
    ]

    records = {}

    for record_type in record_types:

        records[record_type] = query_dns_records(
            domain,
            record_type
        )

    return records

def check_spf_record(txt_records):
    """
    Examine TXT records and identify an SPF policy.
    """

    spf_records = [
        record for record in txt_records
        if record.lower().startswith("v=spf1")
    ]

    if not spf_records:
        return make_finding(
            check="DNS Security",
            status="warning",
            severity="medium",
            title="SPF Record Missing",
            details="No SPF record was detected in the domain's TXT records.",
            recommendation="Publish an SPF record that identifies authorised email-sending servers."
        )

    if len(spf_records) > 1:
        return make_finding(
            check="DNS Security",
            status="warning",
            severity="high",
            title="Multiple SPF Records Detected",
            details="More than one SPF record was found. Multiple SPF records can cause SPF evaluation errors.",
            recommendation="Combine the authorised sending mechanisms into one SPF record.",
            evidence=spf_records
        )

    spf = spf_records[0]

    if "~all" in spf:
        status = "pass"
        severity = "info"
        title = "SPF Record Present - Soft Fail"
        details = "An SPF record exists and uses the soft-fail mechanism."

    elif "-all" in spf:
        status = "pass"
        severity = "info"
        title = "SPF Record Present - Hard Fail"
        details = "An SPF record exists and uses the hard-fail mechanism."

    elif "?all" in spf:
        status = "warning"
        severity = "medium"
        title = "SPF Record Uses Neutral Policy"
        details = "The SPF record uses a neutral policy, which does not explicitly reject unauthorised senders."

    elif "+all" in spf:
        status = "fail"
        severity = "high"
        title = "Insecure SPF Policy"
        details = "The SPF record permits all senders, defeating its intended sender restriction."

    else:
        status = "warning"
        severity = "medium"
        title = "SPF Policy Requires Review"
        details = "An SPF record exists, but its final all mechanism was not recognised."

    return make_finding(
        check="DNS Security",
        status=status,
        severity=severity,
        title=title,
        details=details,
        recommendation="Review the SPF policy and ensure that only authorised sending sources are permitted.",
        evidence=spf
    )

def check_dmarc_record(domain):
    """
    Examine the DMARC record of a domain.
    """

    dmarc_domain = "_dmarc." + domain

    dmarc_records = query_dns_records(
        dmarc_domain,
        "TXT"
    )

    matching_records = [
        record for record in dmarc_records
        if record.lower().startswith("v=dmarc1")
    ]

    if not matching_records:
        return make_finding(
            check="DNS Security",
            status="warning",
            severity="high",
            title="DMARC Record Missing",
            details="No DMARC policy was detected.",
            recommendation="Publish a valid DMARC record at the _dmarc subdomain."
        )

    if len(matching_records) > 1:
        return make_finding(
            check="DNS Security",
            status="warning",
            severity="high",
            title="Multiple DMARC Records Detected",
            details="More than one DMARC record was found.",
            recommendation="Configure one valid DMARC record.",
            evidence=matching_records
        )

    dmarc = matching_records[0]

    policy = None

    for item in dmarc.split(";"):
        item = item.strip()

        if item.lower().startswith("p="):
            policy = item.split("=", 1)[1].strip().lower()
            break

    if policy == "reject":
        status = "pass"
        severity = "info"
        title = "DMARC Reject Policy Configured"
        details = "The DMARC policy instructs receiving servers to reject messages that fail DMARC evaluation."

    elif policy == "quarantine":
        status = "pass"
        severity = "info"
        title = "DMARC Quarantine Policy Configured"
        details = "The DMARC policy instructs receiving servers to quarantine messages that fail DMARC evaluation."

    elif policy == "none":
        status = "warning"
        severity = "medium"
        title = "DMARC Monitoring Policy Only"
        details = "The DMARC policy monitors authentication results without requesting quarantine or rejection."

    else:
        status = "warning"
        severity = "high"
        title = "DMARC Policy Requires Review"
        details = "A valid DMARC policy value was not identified."

    return make_finding(
        check="DNS Security",
        status=status,
        severity=severity,
        title=title,
        details=details,
        recommendation="Review DMARC alignment and gradually move towards an enforcement policy where appropriate.",
        evidence=dmarc
    )

def check_dns_security(target):
    """
    Perform a DNS security assessment.

    Collects DNS records and evaluates
    SPF and DMARC configurations.
    """

    domain = normalize_domain(target)

    records = collect_dns_records(domain)

    findings = []

    # Check A record.
    if records["A"]:
        findings.append(make_finding(
            check="DNS Records",
            status="pass",
            severity="info",
            title="IPv4 DNS Record Found",
            details="The domain has an IPv4 address record.",
            evidence=records["A"]
        ))
    else:
        findings.append(make_finding(
            check="DNS Records",
            status="warning",
            severity="low",
            title="IPv4 DNS Record Not Found",
            details="No IPv4 A record was detected."
        ))

    # Check MX record.
    if records["MX"]:
        findings.append(make_finding(
            check="DNS Records",
            status="pass",
            severity="info",
            title="Mail Exchange Record Found",
            details="The domain has an MX record.",
            evidence=records["MX"]
        ))
    else:
        findings.append(make_finding(
            check="DNS Records",
            status="warning",
            severity="medium",
            title="Mail Exchange Record Missing",
            details="No MX record was detected.",
            recommendation="If the domain receives email, configure an appropriate MX record."
        ))

    # Check nameserver records.
    if records["NS"]:
        findings.append(make_finding(
            check="DNS Records",
            status="pass",
            severity="info",
            title="Nameserver Records Found",
            details="The domain has nameserver records.",
            evidence=records["NS"]
        ))
    else:
        findings.append(make_finding(
            check="DNS Records",
            status="warning",
            severity="medium",
            title="Nameserver Records Missing",
            details="No NS records were detected."
        ))

    # Evaluate SPF.
    findings.append(
        check_spf_record(records["TXT"])
    )

    # Evaluate DMARC.
    findings.append(
        check_dmarc_record(domain)
    )

    return findings

