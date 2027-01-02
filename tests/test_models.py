import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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
