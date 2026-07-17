"""
Data model for a pentest finding and engagement metadata.
Kept deliberately simple (dataclasses, no ORM) so the tool has no
hidden dependencies and the YAML schema maps 1:1 to Python objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .cvss import calculate, CvssResult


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
                f"Finding '{data.get('id', '?')}' está sem campos obrigatórios: "
                f"{', '.join(missing)}"
            )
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
            status=data.get("status", "Open"),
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

    @classmethod
    def from_dict(cls, data: dict) -> "Engagement":
        meta = data.get("engagement", {})
        required = ["client_name", "project_name", "tester_name", "start_date", "end_date"]
        missing = [f for f in required if f not in meta]
        if missing:
            raise ValueError(
                f"Seção 'engagement' está sem campos obrigatórios: {', '.join(missing)}"
            )
        findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        if not findings:
            raise ValueError("O arquivo de input não contém nenhum finding.")
        return cls(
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
        )

    def findings_sorted(self) -> List[Finding]:
        """Highest CVSS score first; ties broken by id for determinism."""
        return sorted(self.findings, key=lambda f: (-f.score, f.id))

    def severity_counts(self) -> dict:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
