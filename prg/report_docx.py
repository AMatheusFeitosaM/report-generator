"""Word (.docx) report renderer."""

from __future__ import annotations

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Pt

from .legal import RESULT_LABELS, build_regulatory_blocks
from .models import Engagement, Finding
from .regulations import CONTROLS
from .report_md import _executive_summary_text, SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": "C00000",
    "High": "E36C09",
    "Medium": "FFC000",
    "Low": "92D050",
    "None": "D9D9D9",
}

RESULT_COLORS = {
    RESULT_LABELS["effective"]: "92D050",
    RESULT_LABELS["partially_effective"]: "FFC000",
    RESULT_LABELS["ineffective"]: "E36C09",
    RESULT_LABELS["deficiency"]: "E36C09",
    RESULT_LABELS["not_tested"]: "D9D9D9",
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
    controls = ", ".join(CONTROLS[c] for c in f.controls) or "None"

    meta = doc.add_paragraph()
    meta.add_run(f"Status: {f.status}   |   Affected assets: {assets}\n").bold = False
    meta.add_run(f"CVSS vector: {cvss.vector}\n").italic = True
    meta.add_run(f"Personal-data categories declared: {tags}\n").italic = True
    meta.add_run(f"Controls affected: {controls}").italic = True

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


def _add_regulatory_sections(doc: Document, eng: Engagement) -> None:
    for b in build_regulatory_blocks(eng):
        if b.kind == "heading":
            _add_heading(doc, b.text, level=b.level)
        elif b.kind == "bullet":
            doc.add_paragraph(b.text, style="List Bullet")
        elif b.kind == "note":
            doc.add_paragraph().add_run(b.text).italic = True
        elif b.kind == "table":
            table = doc.add_table(rows=0, cols=len(b.rows[0]))
            table.style = "Light Grid Accent 1"
            for row in b.rows:
                cells = table.add_row().cells
                for cell, text in zip(cells, row):
                    cell.text = text
                    if text in RESULT_COLORS:
                        _shade_cell(cell, RESULT_COLORS[text])
            doc.add_paragraph()
        else:
            doc.add_paragraph(b.text)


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

    _add_regulatory_sections(doc, eng)

    doc.save(output_path)
