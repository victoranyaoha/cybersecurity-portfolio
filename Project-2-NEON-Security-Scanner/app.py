
import os
import re
import uuid

from flask import Flask, render_template, request, send_file

# Import NEON security modules.
from modules.common import normalize_domain, make_finding
from modules.http_client import safe_http_get
from modules.header_checker import check_security_headers
from modules.ssl_checker import check_ssl_certificate
from modules.port_checker import check_open_ports
from modules.dns_checker import check_dns_security
from modules.email_checker import check_email_security
from modules.report_generator import generate_assessment_report


# Create the NEON web application.
app = Flask(__name__)


# Main application route.
@app.route("/")
def home():
    return render_template("index.html")


# Function to run an individual security check safely.
def run_check(check_name, check_function, target):

    try:
        return check_function(target)

    except Exception as error:

        return [
            make_finding(
                check=check_name,
                status="error",
                severity="info",
                title=f"{check_name} Assessment Error",
                details=str(error),
                recommendation="Check the target and try again."
            )
        ]


# Website scanning route.
@app.route("/scan", methods=["POST"])
def scan():

    # Collect the submitted website address.
    target = request.form.get("target", "").strip()

    # Validate the website address.
    try:
        domain = normalize_domain(target)

    except ValueError as error:
        return str(error), 400

    # Store all security findings here.
    findings = []

    # 1. HTTP connection and security headers.
    try:

        response = safe_http_get(domain)

        header_findings = check_security_headers(response)

        findings.extend(header_findings)

    except Exception as error:

        findings.append(
            make_finding(
                check="HTTP Connection",
                status="error",
                severity="info",
                title="HTTP Assessment Error",
                details=str(error),
                recommendation="Check the website connection and try again."
            )
        )

    # 2. SSL/TLS certificate assessment.
    findings.extend(
        run_check(
            "SSL/TLS",
            check_ssl_certificate,
            domain
        )
    )

    # 3. Network port assessment.
    findings.extend(
        run_check(
            "Network Ports",
            check_open_ports,
            domain
        )
    )

    # 4. DNS security assessment.
    findings.extend(
        run_check(
            "DNS Security",
            check_dns_security,
            domain
        )
    )

    # 5. Email security assessment.
    findings.extend(
        run_check(
            "Email Security",
            check_email_security,
            domain
        )
    )

    # Remove duplicate security findings.
    unique_findings = []
    seen_findings = set()

    for finding in findings:

        finding_key = (
            finding["title"],
            finding["status"]
        )

        if finding_key not in seen_findings:

            unique_findings.append(finding)

            seen_findings.add(finding_key)

    findings = unique_findings

    # Calculate the number of findings by status.
    summary = {
        "pass": sum(1 for item in findings if item["status"] == "pass"),
        "info": sum(1 for item in findings if item["status"] == "info"),
        "warning": sum(1 for item in findings if item["status"] == "warning"),
        "fail": sum(1 for item in findings if item["status"] == "fail"),
        "error": sum(1 for item in findings if item["status"] == "error")
    }

    # Generate the PDF assessment report.
    pdf_buffer = generate_assessment_report(
        domain,
        findings,
        summary
    )

    # Create a folder for generated reports.
    report_directory = os.path.join(
        app.instance_path,
        "reports"
    )

    os.makedirs(report_directory, exist_ok=True)

    # Give this report a unique filename.
    report_id = uuid.uuid4().hex

    report_path = os.path.join(
        report_directory,
        f"{report_id}.pdf"
    )

    # Save the PDF file.
    with open(report_path, "wb") as report_file:
        report_file.write(pdf_buffer.getvalue())

    # Display the results page and download link.
    return render_template(
        "index.html",
        target=domain,
        findings=findings,
        summary=summary,
        report_download_url=f"/download/{report_id}"
    )


# Download generated PDF report.
@app.route("/download/<report_id>")
def download_report(report_id):

    # Accept only valid report identifiers.
    if not re.fullmatch(r"[a-f0-9]{32}", report_id):
        return "Invalid report reference.", 400

    report_directory = os.path.join(
        app.instance_path,
        "reports"
    )

    report_path = os.path.join(
        report_directory,
        f"{report_id}.pdf"
    )

    # Confirm that the report exists.
    if not os.path.isfile(report_path):
        return "Report not found. Please run the assessment again.", 404

    return send_file(
        report_path,
        as_attachment=True,
        download_name="NEON_Security_Assessment_Report.pdf",
        mimetype="application/pdf"
    )


# Start the application.
if __name__ == "__main__":
    app.run(debug=False)

