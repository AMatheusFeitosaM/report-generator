"""Markdown report renderer."""

from __future__ import annotations

from .legal import Block, build_regulatory_blocks
from .models import Engagement, Finding
from .regulations import CONTROLS

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "None"]


def _executive_summary_text(eng: Engagement) -> str:
    counts = eng.severity_counts()
    total = len(eng.findings)
    present = [f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s] > 0]
    breakdown = ", ".join(present) if present else "no findings"
    return (
        f"During the engagement conducted between {eng.start_date} and "
        f"{eng.end_date}, {total} finding(s) were identified against the "
        f"scope described below, including {breakdown}."
    )


def _finding_section(f: Finding, index: int) -> str:
    cvss = f.cvss()
    assets = ", ".join(f.affected_assets) if f.affected_assets else "Not specified"
    refs = "\n".join(f"- {r}" for r in f.references) if f.references else "- None provided"
    tags = ", ".join(f.data_exposed) if f.data_exposed else "None"
    controls = ", ".join(CONTROLS[c] for c in f.controls) or "None"

    lines = [
        f"### {index}.{f.id} — {f.title} ({f.severity}, CVSS {cvss.base_score})",
        "",
        f"**Status:** {f.status}",
        f"**Affected assets:** {assets}",
        f"**CVSS vector:** `{cvss.vector}`",
        f"**Personal-data categories declared:** {tags}",
        f"**Controls affected:** {controls}",
        "",
        "**Description**",
        "",
        f.description,
        "",
        "**Impact**",
        "",
        f.impact or "Not specified.",
        "",
        "**Evidence**",
        "",
        f"```\n{f.evidence}\n```" if f.evidence else "Not provided.",
        "",
        "**Remediation**",
        "",
        f.remediation or "Not specified.",
        "",
        "**References**",
        "",
        refs,
        "",
    ]
    return "\n".join(lines)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _render_block(b: Block) -> str:
    if b.kind == "heading":
        return f"\n{'#' * (b.level + 1)} {b.text}\n"
    if b.kind == "bullet":
        return f"- {b.text}"
    if b.kind == "note":
        return f"\n> {b.text}\n"
    if b.kind == "table":
        header, *body = b.rows
        lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in body]
        return "\n".join(lines) + "\n"
    return f"{b.text}\n"


def build_markdown(eng: Engagement) -> str:
    counts = eng.severity_counts()
    breakdown = " · ".join(f"{k}: {v}" for k, v in counts.items() if v > 0)

    parts = [
        f"# Penetration Test Report — {eng.project_name}",
        "",
        f"**Client:** {eng.client_name}  ",
        f"**Tester:** {eng.tester_name} ({eng.tester_title})  ",
        f"**Engagement window:** {eng.start_date} to {eng.end_date}  ",
        f"**Report date:** {eng.report_date or eng.end_date}",
        "",
        "## 1. Executive Summary",
        "",
        _executive_summary_text(eng),
        "",
        f"Severity breakdown: {breakdown}",
        "",
        "## 2. Scope",
        "",
    ]
    for s in eng.scope or ["Not specified"]:
        parts.append(f"- {s}")
    parts.append("")
    parts.append("## 3. Methodology")
    parts.append("")
    parts.append(eng.methodology or "Not specified.")
    parts.append("")
    parts.append("## 4. Findings Summary")
    parts.append("")
    parts.append("| ID | Title | Severity | CVSS | Status |")
    parts.append("|----|-------|----------|------|--------|")
    for f in eng.findings_sorted():
        parts.append(f"| {f.id} | {f.title} | {f.severity} | {f.score} | {f.status} |")
    parts.append("")
    parts.append("## 5. Detailed Findings")
    parts.append("")
    for i, f in enumerate(eng.findings_sorted()):
        parts.append(_finding_section(f, i + 1))

    parts.append("## 6. Disclaimer")
    parts.append("")
    parts.append(
        "This report reflects the security posture of the assessed scope "
        "during the engagement window stated above. It does not guarantee "
        "the absence of vulnerabilities outside the defined scope or those "
        "introduced after the assessment date. All CVSS 3.1 base scores "
        "were calculated from the vector strings recorded per finding."
    )
    parts.append("")

    parts.extend(_render_block(b) for b in build_regulatory_blocks(eng))

    return "\n".join(parts)
