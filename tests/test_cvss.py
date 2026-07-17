"""
Unit tests for the CVSS 3.1 calculator, checked against known published
vectors/scores (NVD reference vectors) to catch regressions in the
formula implementation.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from prg.cvss import calculate, InvalidVectorError, severity_for


@pytest.mark.parametrize(
    "vector,expected_score,expected_severity",
    [
        # Textbook maximum severity, Scope Unchanged.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        # Scope Changed case (e.g. sandbox escape style vector).
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        # Low severity: local, high complexity, no privileges gained.
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "Low"),
        # Medium: network, needs low privileges, partial impact.
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"),
    ],
)
def test_known_vectors(vector, expected_score, expected_severity):
    result = calculate(vector)
    assert result.base_score == expected_score
    assert result.severity == expected_severity


def test_no_impact_yields_zero():
    result = calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert result.base_score == 0.0
    assert result.severity == "None"


def test_missing_metric_raises():
    with pytest.raises(InvalidVectorError):
        calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")


def test_unknown_metric_value_raises():
    with pytest.raises(KeyError):
        calculate("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_severity_bounds():
    assert severity_for(0.0) == "None"
    assert severity_for(3.9) == "Low"
    assert severity_for(4.0) == "Medium"
    assert severity_for(6.9) == "Medium"
    assert severity_for(7.0) == "High"
    assert severity_for(9.0) == "Critical"
    assert severity_for(10.0) == "Critical"
