"""
Legal & regulatory appendix generator.

Connects the technical findings of an engagement to the data-protection
frameworks that may be engaged when a vulnerability exposes (or risks
exposing) personal data: LGPD (Brazil), GDPR (European Union), and the
sectoral / state-level patchwork that applies in the United States.

Design intent
-------------
This module does NOT render a legal opinion and does not decide that any
law was in fact violated. It flags *potential relevance* of a framework
based on (a) which personal-data categories were declared present via the
`data_exposed` tag on each finding, and (b) the severity of the findings
that expose them. Every generated paragraph is phrased conditionally
("may engage", "is commonly treated as") and the appendix always closes
with a disclaimer recommending confirmation with qualified counsel in
each applicable jurisdiction. That mirrors how this connection should
actually be drawn in a real client-facing report: it's a flag for legal
and compliance teams to run down, not a finding of liability.

If no finding declares any `data_exposed` category, the appendix is
skipped entirely -- an engagement with no personal-data exposure has
nothing to flag here, and a template paragraph with no real content
behind it would just be noise in the report.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .models import Engagement, Finding

# --- Per-jurisdiction, per-data-category notes -------------------------
# Kept short and citation-anchored on purpose: this is a pointer to the
# relevant article/regime, not a substitute for reading it.

LGPD_NOTES: Dict[str, str] = {
    "pii": (
        "Falls within LGPD's general definition of personal data "
        "('dado pessoal', Art. 5º, I, Lei 13.709/2018)."
    ),
    "credentials": (
        "Access credentials are not personal data per se, but their "
        "compromise creates a pathway to unauthorized processing of "
        "personal data, engaging the security duty of Art. 46."
    ),
    "financial": (
        "Financial data is personal data under LGPD and is frequently "
        "used for credit scoring / profiling, an activity the ANPD has "
        "flagged for heightened scrutiny."
    ),
    "health": (
        "Health data is expressly listed as sensitive personal data "
        "('dado pessoal sensível', Art. 5º, II), triggering the "
        "reinforced legal bases and safeguards of Art. 11."
    ),
    "biometric": (
        "Biometric data is expressly listed as sensitive personal data "
        "under Art. 5º, II, triggering Art. 11's reinforced regime."
    ),
    "children": (
        "Data belonging to children/adolescents receives reinforced "
        "protection under Art. 14, which requires specific, highlighted "
        "consent from at least one parent or legal guardian."
    ),
    "location": (
        "Precise location data capable of identifying a natural person "
        "is commonly treated as personal data under LGPD."
    ),
}

GDPR_NOTES: Dict[str, str] = {
    "pii": (
        "Falls within the GDPR definition of personal data "
        "(Art. 4(1), Regulation (EU) 2016/679)."
    ),
    "credentials": (
        "Credential compromise implicates the integrity/confidentiality "
        "principle of Art. 5(1)(f) and the security-of-processing duty "
        "of Art. 32."
    ),
    "financial": (
        "Financial data is personal data under GDPR; profiling based on "
        "it may also engage Art. 22 depending on how it is used."
    ),
    "health": (
        "Health data is a special category of personal data under "
        "Art. 9(1), processed only under the narrow exceptions of "
        "Art. 9(2)."
    ),
    "biometric": (
        "Biometric data used for unique identification is a special "
        "category under Art. 9(1)."
    ),
    "children": (
        "Processing children's data engages Art. 8's conditions for "
        "consent in relation to information society services."
    ),
    "location": (
        "Location data identifying a natural person is personal data "
        "under GDPR and is separately addressed by the ePrivacy regime "
        "where telecom/electronic communications data is involved."
    ),
}

# The US has no single omnibus statute; the relevant regime depends on
# the data category and the sector of the client. This is intentionally
# framed as "which regime is likely to apply", not a single citation.
US_NOTES: Dict[str, str] = {
    "pii": (
        "All 50 states have breach-notification statutes covering PII; "
        "depending on the client's footprint and revenue, the CCPA/CPRA "
        "(California) may also apply."
    ),
    "credentials": (
        "Most state breach-notification statutes explicitly include "
        "compromised login credentials (username/email + password or "
        "security question) as notice-triggering data elements."
    ),
    "financial": (
        "If the client is a financial institution or handles financial "
        "data on one's behalf, the GLBA Safeguards Rule is likely "
        "relevant; payment card data separately falls under PCI DSS "
        "contractual obligations rather than a statute."
    ),
    "health": (
        "If the client is a HIPAA covered entity or business associate, "
        "the HIPAA Security Rule and Breach Notification Rule are "
        "likely relevant."
    ),
    "biometric": (
        "Several states (e.g. Illinois' BIPA, Texas, Washington) impose "
        "specific biometric-data statutes with their own notice and "
        "consent requirements."
    ),
    "children": (
        "Data belonging to children under 13 engages COPPA; several "
        "states also impose additional age-appropriate-design duties."
    ),
    "location": (
        "Precise geolocation data is treated as sensitive personal "
        "information under several state privacy laws (e.g. CCPA/CPRA's "
        "'sensitive personal information' category)."
    ),
}

FRAMEWORK_LABELS = {
    "br": "Brazil — LGPD (Lei nº 13.709/2018)",
    "eu": "European Union — GDPR (Regulation (EU) 2016/679)",
    "us": "United States — sectoral & state-level framework",
}

NOTES_BY_JURISDICTION = {
    "br": LGPD_NOTES,
    "eu": GDPR_NOTES,
    "us": US_NOTES,
}

# Findings at these severities are treated as materially raising the
# "was there a reportable incident" question, not just a theoretical one.
NOTIFICATION_RELEVANT_SEVERITIES = {"Critical", "High"}


@dataclass
class LegalAppendix:
    """Structured result the renderers (md/docx) turn into report text."""

    applicable: bool
    data_categories: List[str]
    jurisdiction_notes: Dict[str, List[str]]  # jurisdiction -> list of notes
    notification_flag: bool  # True if a Critical/High finding exposes data
    findings_by_category: Dict[str, List[str]]  # category -> [finding ids]


def build_legal_appendix(engagement: Engagement) -> LegalAppendix:
    categories = engagement.data_categories_present()

    if not categories:
        return LegalAppendix(
            applicable=False,
            data_categories=[],
            jurisdiction_notes={},
            notification_flag=False,
            findings_by_category={},
        )

    jurisdictions = [j for j in engagement.jurisdictions if j in NOTES_BY_JURISDICTION]

    jurisdiction_notes: Dict[str, List[str]] = {}
    for j in jurisdictions:
        notes_map = NOTES_BY_JURISDICTION[j]
        jurisdiction_notes[j] = [notes_map[c] for c in categories if c in notes_map]

    findings_by_category: Dict[str, List[str]] = {c: [] for c in categories}
    notification_flag = False
    for f in engagement.findings_sorted():
        for c in f.data_exposed:
            findings_by_category.setdefault(c, []).append(f.id)
        if f.data_exposed and f.severity in NOTIFICATION_RELEVANT_SEVERITIES:
            notification_flag = True

    return LegalAppendix(
        applicable=True,
        data_categories=categories,
        jurisdiction_notes=jurisdiction_notes,
        notification_flag=notification_flag,
        findings_by_category=findings_by_category,
    )


LEGAL_DISCLAIMER = (
    "This section identifies potential relevance of data-protection "
    "frameworks based on the personal-data categories declared for each "
    "finding; it is generated from the engagement's technical findings "
    "and is not a legal opinion, a determination that any law was "
    "violated, or a substitute for review by qualified counsel in each "
    "jurisdiction where the client operates or holds data subjects."
)

NOTIFICATION_NOTE = (
    "One or more Critical/High findings in this engagement expose a "
    "declared personal-data category. If any of these conditions were "
    "found to exist in production (rather than in the tested "
    "environment), the client's legal/compliance team should assess "
    "whether a reportable incident occurred and, if so, run the "
    "applicable notification clock: LGPD requires communication to the "
    "ANPD and data subjects within a reasonable time (Art. 48); GDPR "
    "requires notification to the supervisory authority within 72 "
    "hours of becoming aware, where feasible (Art. 33), plus notice to "
    "data subjects for high-risk cases (Art. 34); most US state statutes "
    "require notice 'without unreasonable delay', with several states "
    "imposing fixed outer-bound deadlines (e.g. 30-45 days)."
)


def build_markdown_section(appendix: LegalAppendix) -> str:
    if not appendix.applicable:
        return ""

    lines = ["## 7. Legal & Regulatory Considerations", ""]
    lines.append(
        "The following findings declared exposure of personal-data "
        "categories, which may engage the data-protection frameworks "
        "below:"
    )
    lines.append("")
    for cat, ids in sorted(appendix.findings_by_category.items()):
        if ids:
            lines.append(f"- **{cat}**: {', '.join(ids)}")
    lines.append("")

    for j, notes in appendix.jurisdiction_notes.items():
        if not notes:
            continue
        lines.append(f"### {FRAMEWORK_LABELS[j]}")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    if appendix.notification_flag:
        lines.append(f"> **Possible notification duty.** {NOTIFICATION_NOTE}")
        lines.append("")

    lines.append(f"*{LEGAL_DISCLAIMER}*")
    lines.append("")
    return "\n".join(lines)
