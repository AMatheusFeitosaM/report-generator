"""
CVSS v3.1 Base Score calculator.

Implements the official Base Score formula as specified by FIRST.org
(https://www.first.org/cvss/v3.1/specification-document), section 7.1 / 7.4.

This does not depend on any external library -- it is a from-scratch,
auditable implementation, which matters for a security report generator:
the scoring math should be inspectable by anyone reviewing the report,
not a black box import.
"""

from __future__ import annotations

from dataclasses import dataclass
from math import ceil


# --- Metric weight tables (CVSS v3.1 Base) -----------------------------

AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}

# Privilege Required depends on the Scope value.
PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},  # Scope Unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},  # Scope Changed
}

SEVERITY_BANDS = (
    (0.0, 0.0, "None"),
    (0.1, 3.9, "Low"),
    (4.0, 6.9, "Medium"),
    (7.0, 8.9, "High"),
    (9.0, 10.0, "Critical"),
)

METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

METRIC_LABELS = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality",
    "I": "Integrity",
    "A": "Availability",
}


class InvalidVectorError(ValueError):
    """Raised when a CVSS vector string is malformed or incomplete."""


@dataclass(frozen=True)
class CvssResult:
    vector: str
    base_score: float
    severity: str
    impact_subscore: float
    exploitability_subscore: float


def _round_up(value: float) -> float:
    """
    CVSS-specified round-up: round to the nearest 0.1, always upward.
    Implements the exact integer-based algorithm from the spec to avoid
    ordinary floating point rounding errors.
    """
    int_value = int(round(value * 100000))
    if int_value % 10000 == 0:
        return int_value / 100000
    return (int_value // 10000 + 1) / 10.0


def parse_vector(vector: str) -> dict:
    """
    Parse a CVSS v3.1 vector string, e.g.:
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    Returns a dict of metric -> value. Raises InvalidVectorError if any
    required metric is missing or unrecognized.
    """
    parts = vector.strip().split("/")
    if parts and parts[0].startswith("CVSS:"):
        parts = parts[1:]

    metrics = {}
    for part in parts:
        if ":" not in part:
            raise InvalidVectorError(f"Segmento inválido no vetor CVSS: '{part}'")
        key, value = part.split(":", 1)
        metrics[key] = value

    missing = [m for m in METRIC_ORDER if m not in metrics]
    if missing:
        raise InvalidVectorError(
            f"Vetor CVSS incompleto. Faltando: {', '.join(missing)} "
            f"(vetor recebido: '{vector}')"
        )
    return metrics


def severity_for(score: float) -> str:
    for low, high, label in SEVERITY_BANDS:
        if low <= score <= high:
            return label
    raise ValueError(f"Score fora da faixa 0-10: {score}")


def calculate(vector: str) -> CvssResult:
    """
    Compute the CVSS v3.1 Base Score from a full vector string.
    """
    m = parse_vector(vector)

    av = AV_WEIGHTS[m["AV"]]
    ac = AC_WEIGHTS[m["AC"]]
    ui = UI_WEIGHTS[m["UI"]]
    scope = m["S"]
    pr = PR_WEIGHTS[scope][m["PR"]]
    c = CIA_WEIGHTS[m["C"]]
    i = CIA_WEIGHTS[m["I"]]
    a = CIA_WEIGHTS[m["A"]]

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif scope == "U":
        base_score = _round_up(min(impact + exploitability, 10))
    else:
        base_score = _round_up(min(1.08 * (impact + exploitability), 10))

    return CvssResult(
        vector=vector,
        base_score=round(base_score, 1),
        severity=severity_for(base_score),
        impact_subscore=round(max(impact, 0.0), 2),
        exploitability_subscore=round(exploitability, 2),
    )
