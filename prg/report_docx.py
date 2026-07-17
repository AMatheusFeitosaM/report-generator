"""
Builds a professional pentest report as a .docx file, built directly
from the Engagement object (not converted from Markdown) so that
formatting -- severity color-coding, tables, monospace evidence blocks --
is controlled precisely rather than approximated by a converter.
"""

from __future__ import annotations

from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

from .models import Engagement, Finding

SEVERITY_COLORS = {
    "Critical": RGBColor(0x8B, 0x00, 0x00),
    "High": RGBColor(0xC0, 0x39, 0x2B),
    "Medium": RGBColor(0xB9, 0x77, 0x0E),
    "Low": RGBColor(0x1E, 0x8B, 0x3D),
    "None": RGBColor(0x55, 0x55, 0x55),
}


def _shade_cell(cell, hex_color: str):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    cell._tc.get_or_add_tcPr().append(shd)


def _set_base_style(doc: Document):
    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)
    section = doc.sections[0]
    section.left_margin = Cm(2.5)
    section.right_margin = Cm(2.5)
    section.top_margin = Cm(2.5)
    section.bottom_margin = Cm(2.5)


def _add_heading(doc, text, level=1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.color.rgb = RGBColor(0x1A, 0x1A, 0x1A)
    return h


def _add_kv_table(doc, rows):
    table = doc.add_table(rows=0, cols=2)
    table.style = "Light Grid Accent 1"
    for key, value in rows:
        row = table.add_row().cells
        row[0].text = key
        row[0].paragraphs[0].runs[0].font.bold = True
        row[1].text = str(value)
    doc.add_paragraph()


def _add_findings_summary_table(doc, findings):
    table = doc.add_table(rows=1, cols=5)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    for i, label in enumerate(["ID", "Title", "Severity", "CVSS", "Status"]):
        hdr[i].text = label
        hdr[i].paragraphs[0].runs[0].font.bold = True

    for f in findings:
        row = table.add_row().cells
        row[0].text = f.id
        row[1].text = f.title
        row[2].text = f.severity
        row[3].text = str(f.score)
        row[4].text = f.status
        color = SEVERITY_COLORS.get(f.severity)
        if color:
            row[2].paragraphs[0].runs[0].font.color.rgb = color
            row[2].paragraphs[0].runs[0].font.bold = True
    doc.add_paragraph()


def _add_evidence_block(doc, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    run = p.add_run(text)
    run.font.name = "Consolas"
    run.font.size = Pt(9)
    # Shade the paragraph lightly to visually set it apart as a code block.
    pPr = p._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), "F2F2F2")
    pPr.append(shd)


def _add_finding(doc, f: Finding, index: int):
    cvss = f.cvss()
    _add_heading(doc, f"{index}. [{f.id}] {f.title}", level=2)

    _add_kv_table(
        doc,
        [
            ("Severity", f.severity),
            ("CVSS 3.1 Score", cvss.base_score),
            ("CVSS Vector", cvss.vector),
            ("Status", f.status),
            ("Affected assets", ", ".join(f.affected_assets) or "Not specified"),
        ],
    )

    doc.add_heading("Description", level=3)
    doc.add_paragraph(f.description)

    doc.add_heading("Impact", level=3)
    doc.add_paragraph(f.impact or "Not specified.")

    doc.add_heading("Evidence", level=3)
    if f.evidence:
        _add_evidence_block(doc, f.evidence)
    else:
        doc.add_paragraph("No evidence attached.")

    doc.add_heading("Remediation", level=3)
    doc.add_paragraph(f.remediation or "Not specified.")

    if f.references:
        doc.add_heading("References", level=3)
        for r in f.references:
            doc.add_paragraph(r, style="List Bullet")

    doc.add_paragraph()


def _executive_summary_text(eng: Engagement) -> str:
    counts = eng.severity_counts()
    total = sum(counts.values())
    critical, high = counts["Critical"], counts["High"]

    if total == 0:
        return "No findings were identified during this assessment."
    if critical and high:
        return (
            f"This assessment identified {total} finding(s), including "
            f"{critical} Critical and {high} High severity issue(s) that pose "
            "immediate risk and warrant prioritized remediation."
        )
    if critical:
        return (
            f"This assessment identified {total} finding(s), including "
            f"{critical} Critical severity issue(s) that pose immediate risk "
            "and warrant prioritized remediation."
        )
    if high:
        return (
            f"This assessment identified {total} finding(s), including "
            f"{high} High severity issue(s). No Critical-severity findings "
            "were identified, but the High-severity issues should be "
            "remediated as a priority."
        )
    return (
        f"This assessment identified {total} finding(s), all rated Medium "
        "severity or below. No Critical or High severity issues were "
        "identified during this engagement."
    )


def build_docx(eng: Engagement, output_path: str) -> None:
    doc = Document()
    _set_base_style(doc)

    title = doc.add_heading("Penetration Test Report", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    _add_kv_table(
        doc,
        [
            ("Client", eng.client_name),
            ("Project", eng.project_name),
            ("Engagement window", f"{eng.start_date} – {eng.end_date}"),
            ("Report date", eng.report_date or eng.end_date),
            ("Prepared by", f"{eng.tester_name}, {eng.tester_title}"),
        ],
    )

    doc.add_page_break()

    _add_heading(doc, "1. Executive Summary", level=1)
    doc.add_paragraph(_executive_summary_text(eng))
    counts = eng.severity_counts()
    breakdown = " · ".join(f"{k}: {v}" for k, v in counts.items() if v > 0)
    doc.add_paragraph(f"Severity breakdown: {breakdown}")

    _add_heading(doc, "2. Scope", level=1)
    for s in eng.scope or ["Not specified"]:
        doc.add_paragraph(s, style="List Bullet")

    _add_heading(doc, "3. Methodology", level=1)
    doc.add_paragraph(eng.methodology or "Not specified.")

    _add_heading(doc, "4. Findings Summary", level=1)
    _add_findings_summary_table(doc, eng.findings_sorted())

    _add_heading(doc, "5. Detailed Findings", level=1)
    for i, f in enumerate(eng.findings_sorted()):
        _add_finding(doc, f, i + 1)

    _add_heading(doc, "6. Disclaimer", level=1)
    doc.add_paragraph(
        "This report reflects the security posture of the assessed scope "
        "during the engagement window stated above. It does not guarantee "
        "the absence of vulnerabilities outside the defined scope or those "
        "introduced after the assessment date. All CVSS 3.1 base scores "
        "were calculated from the vector strings recorded per finding."
    )

    doc.save(output_path)
