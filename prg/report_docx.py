"""Word (.docx) report renderer."""

from __future__ import annotations

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Pt

from .legal import FRAMEWORK_LABELS, LEGAL_DISCLAIMER, NOTIFICATION_NOTE, LegalAppendix, build_legal_appendix
from .models import Engagement, Finding
from .report_md import _executive_summary_text, SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": "C00000",
    "High": "E36C09",
    "Medium": "FFC000",
    "Low": "92D050",
    "None": "D9D9D9",
}


def _shade_cell(cell, hex_color: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    cell._tc.get_or_add_tcPr().append(shd)


def _add_heading(doc: Document, text: str, level: int = 1):
    return doc.add_heading(text, level=level)


def _add_findings_summary_table(doc: Document, findings) -> None:
    table = doc.add_table(rows=1, cols=5)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    for i, h in enumerate(["ID", "Title", "Severity", "CVSS", "Status"]):
        hdr[i].text = h

    for f in findings:
        row = table.add_row().cells
        row[0].text = f.id
        row[1].text = f.title
        row[2].text = f.severity
        row[3].text = str(f.score)
        row[4].text = f.status
        _shade_cell(row[2], SEVERITY_COLORS.get(f.severity, "FFFFFF"))


def _add_finding(doc: Document, f: Finding, index: int) -> None:
    cvss = f.cvss()
    _add_heading(doc, f"{index}.{f.id} — {f.title} ({f.severity}, CVSS {cvss.base_score})", level=2)

    assets = ", ".join(f.affected_assets) if f.affected_assets else "Not specified"
    tags = ", ".join(f.data_exposed) if f.data_exposed else "None"

    meta = doc.add_paragraph()
    meta.add_run(f"Status: {f.status}   |   Affected assets: {assets}\n").bold = False
    meta.add_run(f"CVSS vector: {cvss.vector}\n").italic = True
    meta.add_run(f"Personal-data categories declared: {tags}").italic = True

    doc.add_heading("Description", level=3)
    doc.add_paragraph(f.description)

    doc.add_heading("Impact", level=3)
    doc.add_paragraph(f.impact or "Not specified.")

    doc.add_heading("Evidence", level=3)
    p = doc.add_paragraph(f.evidence or "Not provided.")
    for run in p.runs:
        run.font.name = "Consolas"
        run.font.size = Pt(9)

    doc.add_heading("Remediation", level=3)
    doc.add_paragraph(f.remediation or "Not specified.")

    doc.add_heading("References", level=3)
    if f.references:
        for r in f.references:
            doc.add_paragraph(r, style="List Bullet")
    else:
        doc.add_paragraph("None provided.")


def _add_legal_appendix(doc: Document, appendix: LegalAppendix) -> None:
    if not appendix.applicable:
        return

    _add_heading(doc, "7. Legal & Regulatory Considerations", level=1)
    doc.add_paragraph(
        "The following findings declared exposure of personal-data "
        "categories, which may engage the data-protection frameworks "
        "below:"
    )
    for cat, ids in sorted(appendix.findings_by_category.items()):
        if ids:
            doc.add_paragraph(f"{cat}: {', '.join(ids)}", style="List Bullet")

    for j, notes in appendix.jurisdiction_notes.items():
        if not notes:
            continue
        _add_heading(doc, FRAMEWORK_LABELS[j], level=2)
        for note in notes:
            doc.add_paragraph(note, style="List Bullet")

    if appendix.notification_flag:
        _add_heading(doc, "Possible notification duty", level=2)
        p = doc.add_paragraph(NOTIFICATION_NOTE)
        p.runs[0].bold = True

    disclaimer = doc.add_paragraph()
    run = disclaimer.add_run(LEGAL_DISCLAIMER)
    run.italic = True


def build_docx(eng: Engagement, output_path: str) -> None:
    doc = Document()

    title = doc.add_heading(f"Penetration Test Report — {eng.project_name}", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT

    p = doc.add_paragraph()
    p.add_run(f"Client: {eng.client_name}\n").bold = True
    p.add_run(f"Tester: {eng.tester_name} ({eng.tester_title})\n")
    p.add_run(f"Engagement window: {eng.start_date} to {eng.end_date}\n")
    p.add_run(f"Report date: {eng.report_date or eng.end_date}")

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

    _add_legal_appendix(doc, build_legal_appendix(eng))

    doc.save(output_path)
