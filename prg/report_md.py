"""
Builds a professional pentest report in Markdown from an Engagement.

Design choice: the executive summary is generated from the actual
severity distribution, not a generic paragraph, so the report stays
truthful even as the tool is reused across different engagements --
a wrong "no critical issues were found" boilerplate line is worse than
no summary at all.
"""

from __future__ import annotations

from .models import Engagement, Finding

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "None"]


def _executive_summary(eng: Engagement) -> str:
    counts = eng.severity_counts()
    total = sum(counts.values())
    critical, high = counts["Critical"], counts["High"]

    if total == 0:
        risk_line = "No findings were identified during this assessment."
    elif critical and high:
        risk_line = (
            f"This assessment identified **{total} finding(s)**, including "
            f"**{critical} Critical** and **{high} High** severity issue(s) that "
            "pose immediate risk and warrant prioritized remediation."
        )
    elif critical:
        risk_line = (
            f"This assessment identified **{total} finding(s)**, including "
            f"**{critical} Critical** severity issue(s) that pose immediate "
            "risk and warrant prioritized remediation."
        )
    elif high:
        risk_line = (
            f"This assessment identified **{total} finding(s)**, including "
            f"**{high} High** severity issue(s). No Critical-severity findings "
            "were identified, but the High-severity issues should be "
            "remediated as a priority."
        )
    else:
        risk_line = (
            f"This assessment identified **{total} finding(s)**, all rated "
            "Medium severity or below. No Critical or High severity issues "
            "were identified during this engagement."
        )

    breakdown = " · ".join(
        f"{sev}: {counts[sev]}" for sev in SEVERITY_ORDER if counts[sev] > 0
    )

    return (
        f"{risk_line}\n\n"
        f"**Severity breakdown:** {breakdown}\n"
    )


def _finding_section(f: Finding, index: int) -> str:
    cvss = f.cvss()
    assets = "\n".join(f"- {a}" for a in f.affected_assets) or "- Not specified"
    refs = "\n".join(f"- {r}" for r in f.references) or "_None provided._"
    evidence_block = f"\n```\n{f.evidence}\n```\n" if f.evidence else "\n_No evidence attached._\n"

    return f"""### {index}. [{f.id}] {f.title}

| Field | Value |
|---|---|
| **Severity** | {f.severity} |
| **CVSS 3.1 Score** | {cvss.base_score} |
| **CVSS Vector** | `{cvss.vector}` |
| **Status** | {f.status} |

**Affected assets**
{assets}

**Description**

{f.description}

**Impact**

{f.impact or "_Not specified._"}

**Evidence**
{evidence_block}
**Remediation**

{f.remediation or "_Not specified._"}

**References**

{refs}

---
"""


def build_markdown(eng: Engagement) -> str:
    counts = eng.severity_counts()
    findings_sorted = eng.findings_sorted()

    scope_block = "\n".join(f"- {s}" for s in eng.scope) or "- Not specified"

    findings_table_rows = "\n".join(
        f"| {f.id} | {f.title} | {f.severity} | {f.score} | {f.status} |"
        for f in findings_sorted
    )

    report_date = eng.report_date or eng.end_date

    findings_sections = "\n".join(
        _finding_section(f, i + 1) for i, f in enumerate(findings_sorted)
    )

    return f"""# Penetration Test Report

**Client:** {eng.client_name}
**Project:** {eng.project_name}
**Engagement window:** {eng.start_date} – {eng.end_date}
**Report date:** {report_date}
**Prepared by:** {eng.tester_name}, {eng.tester_title}

---

## 1. Executive Summary

{_executive_summary(eng)}

## 2. Scope

{scope_block}

## 3. Methodology

{eng.methodology or "_Not specified._"}

## 4. Findings Summary

| ID | Title | Severity | CVSS | Status |
|---|---|---|---|---|
{findings_table_rows}

## 5. Detailed Findings

{findings_sections}

## 6. Disclaimer

This report reflects the security posture of the assessed scope during the
engagement window stated above. It does not guarantee the absence of
vulnerabilities outside the defined scope or those introduced after the
assessment date. All CVSS 3.1 base scores were calculated from the vector
strings recorded per finding.
"""
