"""
U.S. regulatory sections of the report.

Two sections are built here, both as format-neutral blocks that the Markdown
and Word renderers print, so the two outputs cannot drift apart:

1. Control testing: for each regulation declared in the engagement, which
   controls were tested, what the test showed, and which provision each maps to.
2. Data exposure: which U.S. privacy and breach-notification regimes the
   exposed data categories may engage.

Nothing here is a legal opinion. The tool never infers that a regulation
applies: the engagement file must declare it. It also never reports a control
as working unless a test with evidence was recorded for it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from .models import Engagement
from .regulations import CATALOG_REVIEWED, CONTROLS, REGULATIONS, Regulation

US_NOTES: Dict[str, str] = {
    "pii": (
        "All states, the District of Columbia, Puerto Rico and the Virgin "
        "Islands have breach-notification laws. Definitions and deadlines "
        "vary by state of residence of the affected individuals."
    ),
    "credentials": (
        "Many state breach-notification laws cover online account credentials. "
        "Under the CCPA, an account log-in combined with the password or code "
        "that allows access is sensitive personal information (Cal. Civ. Code "
        "1798.140(ae))."
    ),
    "financial": (
        "If the client is a financial institution under FTC jurisdiction, the "
        "GLBA Safeguards Rule (16 CFR Part 314) may apply. NYDFS-regulated "
        "entities may also be subject to 23 NYCRR Part 500."
    ),
    "health": (
        "If the client is a HIPAA covered entity or business associate, the "
        "Security Rule and the Breach Notification Rule (45 CFR 164.400-414) "
        "may apply. Vendors of personal health records and related entities "
        "outside HIPAA may fall under the FTC Health Breach Notification Rule "
        "(16 CFR Part 318), which sets its own notice duties."
    ),
    "biometric": (
        "State biometric privacy statutes may apply. The Illinois Biometric "
        "Information Privacy Act requires private entities to protect this "
        "data with the reasonable standard of care in their industry (740 ILCS "
        "14/15(e)). It excludes patient information captured in a health care "
        "setting, information used for treatment, payment or operations under "
        "HIPAA (14/10), and financial institutions subject to GLBA Title V "
        "(14/25(c))."
    ),
    "children": (
        "For online services covered by COPPA, 16 CFR 312.8 requires a written "
        "security program for personal information of children under 13, "
        "including regular testing and monitoring of safeguards."
    ),
    "location": (
        "Precise geolocation is sensitive personal information under the CCPA "
        "(Cal. Civ. Code 1798.140(ae)) for businesses that statute covers."
    ),
}

STATE_NOTIFICATION = (
    "State law: notice duties and deadlines depend on the state of residence "
    "of the affected individuals and must be checked state by state."
)

# Severities at which exposed data raises the "was this ever exploited" question.
NOTIFICATION_RELEVANT_SEVERITIES = {"Critical", "High"}

NOTIFICATION_NOTE = (
    "A Critical or High finding exposes a declared data category. A "
    "vulnerability is not by itself a breach, and access by the tester under "
    "this engagement's authorization is not evidence of one. The client should "
    "check logs for earlier unauthorized access and, if any is found, have "
    "counsel assess the following:"
)

LEGAL_DISCLAIMER = (
    "These regulatory sections are generated from the technical results and "
    "the scope declared for the engagement. They are not a legal opinion, a "
    "certification of compliance, or a determination that any law applies or "
    "was violated. A tested control working on the tested assets during the "
    "engagement window does not establish compliance with the provision it "
    "maps to. Regulatory citations were last reviewed on "
    f"{CATALOG_REVIEWED}; confirm current text and applicability with "
    "qualified U.S. counsel."
)

RESULT_LABELS = {
    "effective": "Effective as tested",
    "partially_effective": "Partially effective",
    "ineffective": "Ineffective",
    "deficiency": "Deficiency observed",
    "not_tested": "Not tested",
}


@dataclass
class ControlRow:
    control: str
    label: str
    citations: str
    result: str  # key of RESULT_LABELS
    findings: List[str] = field(default_factory=list)


@dataclass
class Block:
    """One piece of report text: heading, para, bullet, note or table."""

    kind: str
    text: str = ""
    level: int = 1
    rows: List[List[str]] = field(default_factory=list)  # tables; first is header


def control_rows(engagement: Engagement, regulation: Regulation) -> List[ControlRow]:
    """One row per control the regulation maps, tested or not."""
    tests = {t.control: t for t in engagement.controls_tested}
    exempt = regulation.key in engagement.exemptions
    rows = []
    for control, label in CONTROLS.items():
        citations = regulation.controls.get(control)
        if not citations:
            continue

        parts = []
        for c in citations:
            text = c.ref
            if c.spec:
                text += f" ({c.spec})"
            if exempt and c.exemptible:
                text += " (exempt)"
            parts.append(text)

        findings = engagement.findings_for_control(control)
        test = tests.get(control)
        if test is not None:
            result = test.result
        elif any(f.status in ("Open", "Accepted Risk") for f in findings):
            result = "deficiency"
        else:
            result = "not_tested"

        rows.append(
            ControlRow(control, label, "; ".join(parts), result, [f.id for f in findings])
        )
    return rows


def _control_testing_blocks(engagement: Engagement, number: int) -> List[Block]:
    blocks = [Block("heading", f"{number}. U.S. Regulatory Control Testing")]
    blocks.append(
        Block(
            "para",
            "This section relates the technical results to the regulations "
            "declared for this engagement. Controls that were not tested are "
            "listed as such, so the table also shows what this report does not "
            "cover.",
        )
    )
    blocks.append(
        Block(
            "para",
            "Basis for applicability: "
            + (engagement.regulations_basis or "not recorded. Confirm with counsel."),
        )
    )

    if engagement.controls_tested:
        blocks.append(Block("heading", "Control tests performed", level=2))
        table = [["Control", "Test", "Result", "Evidence"]]
        for t in engagement.controls_tested:
            table.append(
                [CONTROLS[t.control], t.test, RESULT_LABELS[t.result], t.evidence or "-"]
            )
        blocks.append(Block("table", rows=table))

    for key in engagement.regulations:
        reg = REGULATIONS[key]
        exempt = key in engagement.exemptions
        blocks.append(Block("heading", reg.name, level=2))
        duty = reg.testing_duty_if_exempt if exempt else reg.testing_duty
        blocks.append(Block("para", f"Testing duty: {duty}"))
        if exempt:
            blocks.append(Block("para", f"Declared exemption: {reg.exemption}."))
        if reg.status_note:
            blocks.append(Block("para", f"Rulemaking status: {reg.status_note}"))
        table = [["Control", "Provision", "Result", "Findings"]]
        for r in control_rows(engagement, reg):
            table.append(
                [r.label, r.citations, RESULT_LABELS[r.result], ", ".join(r.findings) or "-"]
            )
        blocks.append(Block("table", rows=table))
        blocks.append(Block("para", f"Source: {reg.source}"))
    return blocks


def notification_flag(engagement: Engagement) -> bool:
    return any(
        f.data_exposed and f.severity in NOTIFICATION_RELEVANT_SEVERITIES
        for f in engagement.confirmed_findings()
    )


def _data_exposure_blocks(engagement: Engagement, number: int) -> List[Block]:
    categories = engagement.data_categories_present()
    blocks = [Block("heading", f"{number}. Data Exposure and Breach Notification")]
    blocks.append(
        Block("para", "Findings that expose personal data, and the U.S. regimes they may engage:")
    )
    for c in categories:
        ids = [f.id for f in engagement.confirmed_findings() if c in f.data_exposed]
        blocks.append(Block("bullet", f"{c} ({', '.join(ids)}): {US_NOTES[c]}"))

    if notification_flag(engagement):
        blocks.append(Block("heading", "Possible notification duty", level=2))
        blocks.append(Block("note", NOTIFICATION_NOTE))
        for key in engagement.regulations:
            blocks.append(Block("bullet", REGULATIONS[key].notification))
        blocks.append(Block("bullet", STATE_NOTIFICATION))
    return blocks


def build_regulatory_blocks(engagement: Engagement, first_section: int = 7) -> List[Block]:
    """All regulatory blocks, or an empty list if there is nothing to say."""
    blocks: List[Block] = []
    number = first_section
    if engagement.regulations:
        blocks += _control_testing_blocks(engagement, number)
        number += 1
    if engagement.data_categories_present():
        blocks += _data_exposure_blocks(engagement, number)
    if blocks:
        blocks.append(Block("note", LEGAL_DISCLAIMER))
    return blocks
