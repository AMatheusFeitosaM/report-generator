"""
Unit tests for the CVSS 3.1 calculator, checked against known published
vectors/scores (NVD reference vectors) to catch regressions in the
formula implementation.
"""

import pytest

from prg.cvss import calculate, parse_vector, severity_for, InvalidVectorError


@pytest.mark.parametrize(
    "vector,expected_score,expected_severity",
    [
        # Textbook maximum severity, Scope Unchanged.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        # Scope Changed, low privileges required.
        ("CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.0, "Critical"),
        # Scope Changed case (e.g. sandbox escape style vector).
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        # High: network, no privileges, confidentiality-only impact.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
        # Medium: network, needs low privileges, partial impact.
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "Medium"),
        # Low severity: local, high complexity, no privileges gained.
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "Low"),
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
        parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")


def test_unknown_metric_value_raises():
    with pytest.raises(KeyError):
        calculate("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_malformed_segment_raises():
    with pytest.raises(InvalidVectorError):
        parse_vector("CVSS:3.1/AV-N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_missing_version_prefix_still_parses():
    # parse_vector is deliberately tolerant of a missing/short "CVSS:x.y/"
    # header, since some tools omit it -- as long as all 8 metrics are
    # present, the vector is still valid.
    metrics = parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert metrics["AV"] == "N"


def test_severity_bounds():
    assert severity_for(0.0) == "None"
    assert severity_for(3.9) == "Low"
    assert severity_for(4.0) == "Medium"
    assert severity_for(6.9) == "Medium"
    assert severity_for(7.0) == "High"
    assert severity_for(9.0) == "Critical"
    assert severity_for(10.0) == "Critical"
