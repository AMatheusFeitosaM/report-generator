"""
Data model for a pentest finding and engagement metadata.
Kept deliberately simple (dataclasses, no ORM) so the tool has no
hidden dependencies and the YAML schema maps 1:1 to Python objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .cvss import calculate, CvssResult
from .regulations import CONTROLS, REGULATIONS

# Recognized personal-data categories a finding can be tagged with.
# These feed the legal/regulatory appendix (see prg/legal.py). Keeping
# this as a flat, explicit list -- rather than free text -- is what lets
# the legal module reason about which frameworks are potentially engaged.
KNOWN_DATA_CATEGORIES = {
    "pii",
    "credentials",
    "financial",
    "health",
    "biometric",
    "children",
    "location",
}

KNOWN_STATUSES = {"Open", "Remediated", "Accepted Risk", "False Positive"}
TEST_RESULTS = {"effective", "partially_effective", "ineffective", "not_tested"}


def _check_known(values, known, where: str) -> None:
    unknown = [v for v in values if v not in known]
    if unknown:
        raise ValueError(
            f"{where}: unknown value(s) {', '.join(unknown)}. "
            f"Valid: {', '.join(sorted(known))}"
        )


def _str_list(value, where: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{where} must be a list.")
    return [str(v).lower() for v in value]


@dataclass
class ControlTest:
    """A deliberate test of one control, including tests that found nothing wrong."""

    control: str
    test: str
    result: str  # one of TEST_RESULTS
    evidence: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "ControlTest":
        missing = [k for k in ("control", "test", "result") if not data.get(k)]
        if missing:
            raise ValueError(
                f"controls_tested entry is missing required field(s): {', '.join(missing)}"
            )
        control, result = str(data["control"]).lower(), str(data["result"]).lower()
        _check_known([control], CONTROLS, "controls_tested.control")
        _check_known([result], TEST_RESULTS, f"controls_tested '{control}' result")
        evidence = str(data.get("evidence") or "").strip()
        # A claim that a control works needs support in the report itself.
        if result == "effective" and not evidence:
            raise ValueError(
                f"controls_tested '{control}' is marked effective without evidence."
            )
        return cls(control, str(data["test"]).strip(), result, evidence)


@dataclass
class Finding:
    id: str
    title: str
    cvss_vector: str
    affected_assets: List[str]
    description: str
    impact: str
    evidence: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    status: str = "Open"  # Open, Remediated, Accepted Risk, False Positive
    data_exposed: List[str] = field(default_factory=list)
    controls: List[str] = field(default_factory=list)  # keys of regulations.CONTROLS

    _cvss: Optional[CvssResult] = field(default=None, repr=False, compare=False)

    def cvss(self) -> CvssResult:
        if self._cvss is None:
            self._cvss = calculate(self.cvss_vector)
        return self._cvss

    @property
    def severity(self) -> str:
        return self.cvss().severity

    @property
    def score(self) -> float:
        return self.cvss().base_score

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        required = ["id", "title", "cvss_vector", "description"]
        missing = [f for f in required if f not in data]
        if missing:
            raise ValueError(
                f"Finding '{data.get('id', '?')}' is missing required field(s): "
                f"{', '.join(missing)}"
            )

        where = f"Finding '{data['id']}'"
        data_exposed = _str_list(data.get("data_exposed"), f"{where} data_exposed")
        _check_known(data_exposed, KNOWN_DATA_CATEGORIES, f"{where} data_exposed")
        controls = _str_list(data.get("controls"), f"{where} controls")
        _check_known(controls, CONTROLS, f"{where} controls")
        status = data.get("status", "Open")
        _check_known([status], KNOWN_STATUSES, f"{where} status")

        return cls(
            id=str(data["id"]),
            title=data["title"],
            cvss_vector=data["cvss_vector"],
            affected_assets=data.get("affected_assets", []) or [],
            description=data["description"],
            impact=data.get("impact", ""),
            evidence=data.get("evidence", ""),
            remediation=data.get("remediation", ""),
            references=data.get("references", []) or [],
            status=status,
            data_exposed=data_exposed,
            controls=controls,
        )


@dataclass
class Engagement:
    client_name: str
    project_name: str
    tester_name: str
    start_date: str
    end_date: str
    scope: List[str]
    methodology: str
    findings: List[Finding]
    tester_title: str = "Penetration Tester"
    report_date: Optional[str] = None
    # U.S. regulations the client confirmed as applicable. Never inferred.
    regulations: List[str] = field(default_factory=list)
    regulations_basis: str = ""  # who determined applicability, and how
    exemptions: List[str] = field(default_factory=list)  # regulations.exemption claimed
    controls_tested: List[ControlTest] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> "Engagement":
        meta = data.get("engagement", {})
        required = ["client_name", "project_name", "tester_name", "start_date", "end_date"]
        missing = [f for f in required if f not in meta]
        if missing:
            raise ValueError(
                f"Section 'engagement' is missing required field(s): {', '.join(missing)}"
            )
        findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        if not findings:
            raise ValueError("The input file contains no findings.")

        if "jurisdictions" in meta:
            raise ValueError(
                "'jurisdictions' was removed: this version covers U.S. regulations "
                "only. Use 'regulations' instead, with any of: "
                f"{', '.join(sorted(REGULATIONS))}"
            )
        regulations = _str_list(meta.get("regulations"), "regulations")
        _check_known(regulations, REGULATIONS, "regulations")
        exemptions = _str_list(meta.get("exemptions"), "exemptions")
        _check_known(
            exemptions,
            {r for r in regulations if REGULATIONS[r].exemption},
            "exemptions (must be a declared regulation that has a small-entity exemption)",
        )

        controls_tested = [ControlTest.from_dict(t) for t in data.get("controls_tested") or []]
        names = [t.control for t in controls_tested]
        repeated = sorted({n for n in names if names.count(n) > 1})
        if repeated:
            raise ValueError(f"controls_tested lists a control twice: {', '.join(repeated)}")

        engagement = cls(
            client_name=meta["client_name"],
            project_name=meta["project_name"],
            tester_name=meta["tester_name"],
            tester_title=meta.get("tester_title", "Penetration Tester"),
            start_date=meta["start_date"],
            end_date=meta["end_date"],
            scope=meta.get("scope", []) or [],
            methodology=meta.get("methodology", ""),
            report_date=meta.get("report_date"),
            findings=findings,
            regulations=regulations,
            regulations_basis=str(meta.get("regulations_basis") or "").strip(),
            exemptions=exemptions,
            controls_tested=controls_tested,
        )
        for t in controls_tested:
            open_ids = [
                f.id
                for f in engagement.findings_for_control(t.control)
                if f.status in ("Open", "Accepted Risk")
            ]
            if open_ids and t.result in ("effective", "not_tested"):
                raise ValueError(
                    f"controls_tested '{t.control}' is marked {t.result}, but "
                    f"unresolved finding(s) affect it: {', '.join(open_ids)}"
                )
        return engagement

    def confirmed_findings(self) -> List[Finding]:
        """Sorted findings, without false positives."""
        return [f for f in self.findings_sorted() if f.status != "False Positive"]

    def findings_for_control(self, control: str) -> List[Finding]:
        return [f for f in self.confirmed_findings() if control in f.controls]

    def findings_sorted(self) -> List[Finding]:
        """Highest CVSS score first; ties broken by id for determinism."""
        return sorted(self.findings, key=lambda f: (-f.score, f.id))

    def severity_counts(self) -> dict:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def data_categories_present(self) -> List[str]:
        """Data categories exposed by confirmed findings, sorted for determinism."""
        cats = set()
        for f in self.confirmed_findings():
            cats.update(f.data_exposed)
        return sorted(cats)
