
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


def generate_assessment_report(target, findings, summary):
    """
    Generate a downloadable PDF security assessment report.
    Returns the completed PDF as an in-memory file.
    """

    pdf_buffer = BytesIO()

    document = SimpleDocTemplate(
        pdf_buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontSize=23,
        leading=28,
        textColor=colors.HexColor("#123456"),
        alignment=TA_CENTER,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0070C0"),
        spaceBefore=12,
        spaceAfter=7
    ))

    styles.add(ParagraphStyle(
        name="SmallText",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11
    ))

    story = []

    assessment_date = datetime.now(timezone.utc).strftime(
        "%d %B %Y, %H:%M UTC"
    )

    # Recalculate totals directly from the findings.
    statuses = ["pass", "info", "warning", "fail", "error"]

    totals = {
        status: sum(
            1 for item in findings
            if item.get("status", "").lower() == status
        )
        for status in statuses
    }

    # Report cover and assessment information.
    story.append(Paragraph("NEON", styles["ReportTitle"]))
    story.append(Paragraph(
        "WEBSITE SECURITY ASSESSMENT REPORT",
        styles["Heading2"]
    ))
    story.append(Spacer(1, 12))

    story.append(Paragraph(
        f"<b>Website assessed:</b> {escape(str(target))}",
        styles["BodyText"]
    ))

    story.append(Paragraph(
        f"<b>Assessment date:</b> {assessment_date}",
        styles["BodyText"]
    ))

    story.append(Paragraph(
        "<b>Assessment tool:</b> NEON Automated Small Business Security Scanner",
        styles["BodyText"]
    ))

    story.append(Spacer(1, 15))

    # Executive summary.
    story.append(Paragraph(
        "1. Executive Summary",
        styles["SectionHeading"]
    ))

    total_findings = len(findings)

    executive_summary = (
        f"NEON completed a security configuration assessment of "
        f"<b>{escape(str(target))}</b>. The assessment produced "
        f"<b>{total_findings}</b> findings. These include "
        f"{totals['pass']} PASS, {totals['info']} INFO, "
        f"{totals['warning']} WARNING, {totals['fail']} FAIL "
        f"and {totals['error']} ERROR results. "
        "The findings represent observations from the checks performed "
        "and should be reviewed in their technical context."
    )

    story.append(Paragraph(
        executive_summary,
        styles["BodyText"]
    ))

    # Finding totals.
    story.append(Paragraph(
        "2. Assessment Summary",
        styles["SectionHeading"]
    ))

    summary_data = [
        ["Status", "Total"],
        ["PASS", str(totals["pass"])],
        ["INFO", str(totals["info"])],
        ["WARNING", str(totals["warning"])],
        ["FAIL", str(totals["fail"])],
        ["ERROR", str(totals["error"])]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[85 * mm, 35 * mm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123456")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (1, 1), (1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(summary_table)

    # Risk prioritisation.
    story.append(Paragraph(
        "3. Risk Prioritisation",
        styles["SectionHeading"]
    ))

    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4
    }

    risk_findings = [
        item for item in findings
        if item.get("status", "").lower() in ("warning", "fail")
    ]

    risk_findings.sort(
        key=lambda item: severity_order.get(
            item.get("severity", "info").lower(), 5
        )
    )

    if risk_findings:

        for item in risk_findings:
            title = escape(str(item.get("title", "Untitled finding")))
            severity = escape(str(item.get("severity", "Not specified")).upper())
            status = escape(str(item.get("status", "Unknown")).upper())

            story.append(Paragraph(
                f"<b>{severity} - {status}:</b> {title}",
                styles["BodyText"]
            ))

    else:
        story.append(Paragraph(
            "No WARNING or FAIL findings were recorded in this assessment.",
            styles["BodyText"]
        ))

    story.append(Paragraph(
        "Risk priority is based on the severity assigned by NEON. "
        "It is a preliminary prioritisation aid, not a confirmed "
        "measure of exploitability or business impact.",
        styles["SmallText"]
    ))

    # Remediation recommendations.
    story.append(Paragraph(
        "4. Remediation Recommendations",
        styles["SectionHeading"]
    ))

    recommendations = []

    for item in findings:
        recommendation = item.get("recommendation")

        if recommendation:
            recommendations.append((
                item.get("severity", "info").upper(),
                item.get("title", "Finding"),
                recommendation
            ))

    if recommendations:

        for severity, title, recommendation in recommendations:
            story.append(Paragraph(
                f"<b>{escape(str(severity))} - "
                f"{escape(str(title))}:</b> "
                f"{escape(str(recommendation))}",
                styles["BodyText"]
            ))

    else:
        story.append(Paragraph(
            "No remediation recommendations were returned by the checks.",
            styles["BodyText"]
        ))

    # Detailed findings and technical evidence.
    story.append(PageBreak())

    story.append(Paragraph(
        "5. Detailed Security Findings and Technical Evidence",
        styles["SectionHeading"]
    ))

    for number, item in enumerate(findings, start=1):

        title = escape(str(item.get("title", "Untitled finding")))
        check = escape(str(item.get("check", "Not specified")))
        status = escape(str(item.get("status", "Unknown")).upper())
        severity = escape(str(item.get("severity", "Unknown")).upper())
        details = escape(str(item.get("details") or "No details supplied."))
        evidence = escape(str(item.get("evidence") or "No separate evidence supplied."))
        recommendation = escape(
            str(item.get("recommendation") or "No recommendation supplied.")
        )
        timestamp = escape(str(item.get("timestamp") or "Not recorded"))

        story.append(Paragraph(
            f"{number}. {title}",
            styles["Heading3"]
        ))

        finding_data = [
            ["Assessment", check],
            ["Status", status],
            ["Severity", severity],
            ["Details", details],
            ["Technical Evidence", evidence],
            ["Recommendation", recommendation],
            ["Finding Timestamp", timestamp]
        ]

        finding_table_data = []

        for label, value in finding_data:
            finding_table_data.append([
                Paragraph(f"<b>{escape(label)}</b>", styles["SmallText"]),
                Paragraph(value, styles["SmallText"])
            ])

        finding_table = Table(
            finding_table_data,
            colWidths=[42 * mm, 128 * mm]
        )

        finding_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF1F8")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(finding_table)
        story.append(Spacer(1, 10))

    # Scope note.
    story.append(Paragraph(
        "6. Assessment Scope and Important Notice",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "This report reflects only the checks implemented and executed by "
        "NEON at the time of assessment. A PASS result does not guarantee "
        "that a system is free from vulnerabilities. An accessible TCP port "
        "is an observation and does not automatically indicate a vulnerability. "
        "WARNING, FAIL and ERROR results should be reviewed and verified. "
        "Only assess websites and systems for which explicit authorisation "
        "has been obtained.",
        styles["SmallText"]
    ))

    # Footer with page numbers.
    def add_page_number(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            18 * mm,
            10 * mm,
            "NEON Security Assessment Report"
        )
        canvas.drawRightString(
            A4[0] - 18 * mm,
            10 * mm,
            f"Page {doc.page}"
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    pdf_buffer.seek(0)

    return pdf_buffer
