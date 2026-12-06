from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from appinfo import APP_NAME

SEVERITY_COLORS = {
    "LOW": colors.HexColor("#3b82f6"),
    "MEDIUM": colors.HexColor("#f59e0b"),
    "HIGH": colors.HexColor("#f97316"),
    "CRITICAL": colors.HexColor("#ef4444"),
}


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", fontSize=20, leading=24, spaceAfter=4,
        textColor=colors.HexColor("#0f1419"),
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle", fontSize=10, textColor=colors.HexColor("#64748b"),
        spaceAfter=16,
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading", fontSize=13, spaceBefore=14, spaceAfter=8,
        textColor=colors.HexColor("#0f1419"),
    ))
    return styles


def _summary_table(alerts, generated_count, filters_text):
    severity_totals = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for alert in alerts:
        severity_totals[alert.severity.name] += 1

    rows = [
        ["Total alerts in report", str(len(alerts))],
        ["Low", str(severity_totals["LOW"])],
        ["Medium", str(severity_totals["MEDIUM"])],
        ["High", str(severity_totals["HIGH"])],
        ["Critical", str(severity_totals["CRITICAL"])],
        ["Filters applied", filters_text or "None"],
    ]

    table = Table(rows, colWidths=[55 * mm, 100 * mm])
    table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#475569")),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor("#0f1419")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -2), 0.5, colors.HexColor("#e2e8f0")),
    ]))
    return table


def _alerts_table(alerts, styles):
    cell_style = ParagraphStyle(
        name="CellText", fontSize=8, leading=10, textColor=colors.HexColor("#1e293b")
    )

    header = ["Time", "Type", "Severity", "Risk", "Origin", "Source", "Destination", "Description"]
    rows = [header]

    for alert in alerts:
        stamp = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M")
        rows.append([
            Paragraph(stamp, cell_style),
            Paragraph(alert.alert_type, cell_style),
            Paragraph(alert.severity.name.title(), cell_style),
            Paragraph(str(alert.risk_score), cell_style),
            Paragraph(alert.origin_country, cell_style),
            Paragraph(alert.src_ip, cell_style),
            Paragraph(alert.dst_ip, cell_style),
            Paragraph(alert.description, cell_style),
        ])

    widths = [22 * mm, 20 * mm, 16 * mm, 12 * mm, 20 * mm, 24 * mm, 24 * mm, 42 * mm]
    table = Table(rows, colWidths=widths, repeatRows=1)

    style_commands = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f1419")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]

    for row_index, alert in enumerate(alerts, start=1):
        severity_color = SEVERITY_COLORS.get(alert.severity.name)
        if severity_color:
            style_commands.append(("TEXTCOLOR", (2, row_index), (2, row_index), severity_color))

    table.setStyle(TableStyle(style_commands))
    return table


def generate_pdf_report(path: str, alerts: list, filters_text: str = "") -> None:
    styles = _build_styles()
    doc = SimpleDocTemplate(
        path, pagesize=A4,
        topMargin=18 * mm, bottomMargin=16 * mm, leftMargin=16 * mm, rightMargin=16 * mm,
    )

    elements = [
        Paragraph(f"{APP_NAME} — Intrusion Detection Report", styles["ReportTitle"]),
        Paragraph(
            f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["ReportSubtitle"],
        ),
        Paragraph("Summary", styles["SectionHeading"]),
        _summary_table(alerts, len(alerts), filters_text),
        Spacer(1, 10 * mm),
        Paragraph("Detected Alerts", styles["SectionHeading"]),
    ]

    if alerts:
        elements.append(_alerts_table(alerts, styles))
    else:
        elements.append(Paragraph("No alerts match the selected filters.", styles["Normal"]))

    doc.build(elements)