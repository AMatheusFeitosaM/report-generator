"""
U.S. regulatory catalog: which rule provision each technical control maps to.

Citations were checked against a summary of the source listed in
`Regulation.source` on CATALOG_REVIEWED. Two exceptions still need a check of
the full text: 23 NYCRR 500.6 and 500.8(a), which that source only lists.
Rules change, so re-check before relying on this file and update the date.

A mapping means "this control is what that provision is about". It does not
mean the provision prescribes a specific test, and it does not decide whether
a regulation applies to a given client. That is a legal question.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

CATALOG_REVIEWED = "2026-12-31"

# Controls a finding or a control test can be tagged with.
CONTROLS: Dict[str, str] = {
    "access_control": "Access control and least privilege",
    "authentication": "Authentication and MFA",
    "session_management": "Session termination",
    "encryption_at_rest": "Encryption at rest",
    "encryption_in_transit": "Encryption in transit",
    "integrity": "Data integrity",
    "logging_monitoring": "Logging and activity monitoring",
    "malware_protection": "Malicious code protection",
    "vulnerability_management": "Vulnerability management",
    "secure_development": "Application security",
    "asset_inventory": "Asset inventory",
    "change_management": "Change management",
    "incident_response": "Incident response",
    "backup_recovery": "Backup and recovery",
}


@dataclass(frozen=True)
class Citation:
    ref: str
    # HIPAA only: "Required" or "Addressable" (45 CFR 164.306(d)). Empty for
    # standards without implementation specifications and for other rules.
    spec: str = ""
    # True if the regulation's small-entity exemption switches this off.
    exemptible: bool = False


@dataclass(frozen=True)
class Regulation:
    key: str
    name: str
    source: str
    testing_duty: str
    testing_duty_if_exempt: str
    exemption: str  # empty if the rule has no small-entity exemption
    notification: str
    controls: Dict[str, Tuple[Citation, ...]]
    status_note: str = ""


HIPAA = Regulation(
    key="hipaa",
    name="HIPAA Security Rule (45 CFR Part 164, Subpart C)",
    source="https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C",
    testing_duty=(
        "45 CFR 164.308(a)(8) requires periodic technical and nontechnical "
        "evaluation. The rule in force does not mention penetration testing "
        "by name; a penetration test is one way to support the technical "
        "part of that evaluation and does not replace the risk analysis "
        "required by 164.308(a)(1)(ii)(A)."
    ),
    testing_duty_if_exempt="",
    exemption="",
    notification=(
        "HIPAA (45 CFR 164.400-414): an impermissible use or disclosure of "
        "unsecured PHI is presumed to be a breach unless a documented risk "
        "assessment shows a low probability of compromise. Individual notice "
        "is due without unreasonable delay and no later than 60 calendar days "
        "after discovery. Notice to HHS is also required, and to the media "
        "when more than 500 residents of a state or jurisdiction are affected."
    ),
    status_note=(
        "A proposed rule (90 FR 898, January 6, 2025, RIN 0945-AA22) would "
        "require vulnerability scanning at least every six months and "
        "penetration testing at least once every 12 months. It is not in "
        "force: the federal regulatory agenda lists it as a long-term action "
        "with a projected final action of July 2027. This report does not "
        "treat it as an obligation."
    ),
    controls={
        "access_control": (
            Citation("164.312(a)(1)"),
            Citation("164.308(a)(4)(ii)(B)", "Addressable"),
        ),
        "authentication": (
            Citation("164.312(d)"),
            Citation("164.308(a)(5)(ii)(D)", "Addressable"),
        ),
        "session_management": (Citation("164.312(a)(2)(iii)", "Addressable"),),
        "encryption_at_rest": (Citation("164.312(a)(2)(iv)", "Addressable"),),
        "encryption_in_transit": (
            Citation("164.312(e)(1)"),
            Citation("164.312(e)(2)(ii)", "Addressable"),
        ),
        "integrity": (
            Citation("164.312(c)(1)"),
            Citation("164.312(c)(2)", "Addressable"),
        ),
        "logging_monitoring": (
            Citation("164.312(b)"),
            Citation("164.308(a)(1)(ii)(D)", "Required"),
        ),
        "malware_protection": (Citation("164.308(a)(5)(ii)(B)", "Addressable"),),
        "vulnerability_management": (Citation("164.308(a)(1)(ii)(B)", "Required"),),
        "incident_response": (Citation("164.308(a)(6)(ii)", "Required"),),
        "backup_recovery": (
            Citation("164.308(a)(7)(ii)(A)", "Required"),
            Citation("164.308(a)(7)(ii)(B)", "Required"),
        ),
    },
)

GLBA = Regulation(
    key="glba",
    name="GLBA / FTC Safeguards Rule (16 CFR Part 314)",
    source="https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-314",
    testing_duty=(
        "16 CFR 314.4(d)(1) requires regular testing or monitoring of the "
        "effectiveness of key safeguards. Without effective continuous "
        "monitoring, 314.4(d)(2) requires annual penetration testing and "
        "vulnerability assessments at least every six months."
    ),
    testing_duty_if_exempt=(
        "16 CFR 314.4(d)(1) still requires regular testing or monitoring of "
        "the effectiveness of key safeguards. The annual penetration test and "
        "six-month vulnerability assessments of 314.4(d)(2) do not apply "
        "under the declared exemption."
    ),
    exemption=(
        "16 CFR 314.6 (customer information on fewer than 5,000 consumers)"
    ),
    notification=(
        "FTC Safeguards Rule (16 CFR 314.4(j)): a notification event involving "
        "at least 500 consumers must be reported to the FTC as soon as "
        "possible and no later than 30 days after discovery. Unauthorized "
        "access to unencrypted customer information is presumed to be "
        "acquisition unless reliable evidence shows otherwise (314.2(m))."
    ),
    controls={
        "access_control": (Citation("314.4(c)(1)"),),
        "authentication": (Citation("314.4(c)(5)"),),
        "encryption_at_rest": (Citation("314.4(c)(3)"),),
        "encryption_in_transit": (Citation("314.4(c)(3)"),),
        "logging_monitoring": (Citation("314.4(c)(8)"),),
        "vulnerability_management": (Citation("314.4(d)(2)", exemptible=True),),
        "secure_development": (Citation("314.4(c)(4)"),),
        "asset_inventory": (Citation("314.4(c)(2)"),),
        "change_management": (Citation("314.4(c)(7)"),),
        "incident_response": (Citation("314.4(h)", exemptible=True),),
    },
)

NYDFS = Regulation(
    key="nydfs",
    name="NYDFS Cybersecurity Regulation (23 NYCRR Part 500)",
    source="https://www.dfs.ny.gov/system/files/documents/2023/10/rf_fs_2amend23NYCRR500_text_20231101.pdf",
    testing_duty=(
        "23 NYCRR 500.5(a)(1) requires penetration testing from both inside "
        "and outside the information systems' boundaries, by a qualified "
        "internal or external party, at least annually. 500.5(a)(2) requires "
        "automated scans at a frequency set by the risk assessment."
    ),
    testing_duty_if_exempt=(
        "The penetration testing and scanning duties of 23 NYCRR 500.5 do not "
        "apply under the declared limited exemption. MFA duties under 500.12 "
        "remain, in the narrower form that section sets for exempt entities."
    ),
    exemption=(
        "23 NYCRR 500.19(a) (any one of: fewer than 20 employees and "
        "independent contractors; less than $7.5 million gross annual revenue "
        "in each of the last three fiscal years; less than $15 million "
        "year-end total assets; affiliates count as the rule specifies)"
    ),
    notification=(
        "NYDFS (23 NYCRR 500.17(a)): notice of a qualifying cybersecurity "
        "incident is due to the superintendent as promptly as possible and no "
        "later than 72 hours after determining that it occurred."
    ),
    controls={
        "access_control": (Citation("500.7(a)"),),
        "authentication": (Citation("500.12(a)"), Citation("500.7(b)")),
        "encryption_at_rest": (Citation("500.15", exemptible=True),),
        "encryption_in_transit": (Citation("500.15(a)", exemptible=True),),
        "logging_monitoring": (
            Citation("500.6", exemptible=True),
            Citation("500.14(a)(1)", exemptible=True),
        ),
        "malware_protection": (Citation("500.14(a)(2)", exemptible=True),),
        "vulnerability_management": (Citation("500.5", exemptible=True),),
        "secure_development": (Citation("500.8", exemptible=True),),
        "asset_inventory": (Citation("500.13(a)"),),
        "incident_response": (Citation("500.16(a)(1)", exemptible=True),),
        "backup_recovery": (Citation("500.16", exemptible=True),),
    },
)

REGULATIONS: Dict[str, Regulation] = {r.key: r for r in (HIPAA, GLBA, NYDFS)}
