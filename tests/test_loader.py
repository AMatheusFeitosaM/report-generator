from pathlib import Path

import pytest

from prg.loader import load_engagement
from prg.models import Engagement, Finding

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample_findings.yaml"


def test_load_sample_engagement():
    eng = load_engagement(str(SAMPLE))
    assert eng.client_name == "Example Family Clinic (fictional)"
    assert len(eng.findings) == 3


def test_findings_sorted_by_score_desc():
    eng = load_engagement(str(SAMPLE))
    scores = [f.score for f in eng.findings_sorted()]
    assert scores == sorted(scores, reverse=True)


def test_severity_counts_sum_matches_total():
    eng = load_engagement(str(SAMPLE))
    counts = eng.severity_counts()
    assert sum(counts.values()) == len(eng.findings)


def test_finding_missing_required_field_raises():
    with pytest.raises(ValueError):
        Finding.from_dict({"id": "F-99", "title": "Missing fields"})


def test_engagement_without_findings_raises():
    with pytest.raises(ValueError):
        Engagement.from_dict(
            {
                "engagement": {
                    "client_name": "X",
                    "project_name": "Y",
                    "tester_name": "Z",
                    "start_date": "2026-01-01",
                    "end_date": "2026-01-02",
                },
                "findings": [],
            }
        )


def test_finding_unknown_data_category_raises():
    with pytest.raises(ValueError):
        Finding.from_dict(
            {
                "id": "F-99",
                "title": "T",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "description": "D",
                "data_exposed": ["not_a_real_category"],
            }
        )


def test_data_categories_present_is_union_of_findings():
    eng = load_engagement(str(SAMPLE))
    cats = eng.data_categories_present()
    assert "pii" in cats
    assert "health" in cats
    assert "credentials" not in cats
