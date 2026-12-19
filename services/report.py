from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from models import SEVERITIES
from services.risk import ORDER

SEV_COLOR = {"Critical": "#dc3545", "High": "#fd7e14", "Medium": "#e0a800", "Low": "#0aa2c0"}
NAVY = colors.HexColor("#14213d")


def build_report(scan):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm, topMargin=2*cm,
                            bottomMargin=2*cm, title=f"HackScope report - {scan.target}", author="HackScope")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=NAVY, fontSize=26, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=NAVY, spaceBefore=14)
    body = ParagraphStyle("b", parent=ss["BodyText"], leading=14)
    small = ParagraphStyle("s", parent=body, fontSize=8.5, textColor=colors.HexColor("#555555"))
    P = lambda t, s=body: Paragraph(escape(str(t)), s)

    counts = scan.severity_counts()
    f = [Spacer(1, 4*cm), Paragraph("HackScope", h1),
         Paragraph("Security Assessment Report", ss["Heading2"]), Spacer(1, 1*cm)]
    meta = [["Target", scan.target], ["Scan ID", f"#{scan.id}"],
            ["Run by", scan.user.username if scan.user else "-"],
            ["Started (UTC)", scan.started_at.strftime("%Y-%m-%d %H:%M:%S")],
            ["Modules", scan.modules.replace(",", ", ")]]
    t = Table(meta, colWidths=[4*cm, 12*cm])
    t.setStyle(TableStyle([("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.lightgrey), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    f += [t, Spacer(1, 1*cm),
          P("This report lists non-intrusive security checks performed with the owner's permission. "
            "It does not exploit any vulnerability.", small), PageBreak()]

    f.append(Paragraph("Executive summary", h2))
    lvl_col = SEV_COLOR.get(scan.risk_level, "#333333")
    f.append(Paragraph(f'Overall risk score: <b>{scan.risk_score}/100</b> - '
                       f'<font color="{lvl_col}"><b>{escape(scan.risk_level)}</b></font>', body))
    f.append(Paragraph(f"{len(scan.findings)} findings were identified across the selected modules.", body))
    f.append(Spacer(1, 8))
    rows = [["Severity", "Findings"]] + [[s, counts[s]] for s in SEVERITIES]
    st = Table(rows, colWidths=[6*cm, 4*cm])
    style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
             ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey)]
    for i, s in enumerate(SEVERITIES, 1):
        style.append(("TEXTCOLOR", (0, i), (0, i), colors.HexColor(SEV_COLOR[s])))
        style.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    st.setStyle(TableStyle(style))
    f.append(st)
    f.append(Paragraph("Scoring: Critical=10, High=7, Medium=4, Low=1 points; total x2, capped at 100.", small))

    f.append(Paragraph("Detailed findings", h2))
    items = sorted(scan.findings, key=lambda x: (ORDER.get(x.severity, 9), x.module, x.title))
    if not items:
        f.append(P("No findings were identified."))
    for n, x in enumerate(items, 1):
        col = SEV_COLOR.get(x.severity, "#333")
        block = [Paragraph(f'<font color="{col}"><b>[{escape(x.severity)}]</b></font> {n}. {escape(x.title)}', ss["Heading4"]),
                 Paragraph(f"<i>Module: {escape(x.module)}</i>", small),
                 P(x.description or ""), Paragraph(f"<b>Recommendation:</b> {escape(x.recommendation or '')}", body)]
        if x.evidence:
            block.append(Paragraph(f"<b>Evidence:</b> {escape(x.evidence)}", small))
        block.append(Spacer(1, 8))
        f.append(KeepTogether(block))

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(2*cm, 1.2*cm, f"HackScope - {scan.target} - confidential")
        canvas.drawRightString(A4[0] - 2*cm, 1.2*cm, f"Page {d.page}")
        canvas.restoreState()

    doc.build(f, onFirstPage=footer, onLaterPages=footer)
    buf.seek(0)
    return buf
