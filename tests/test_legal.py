from pathlib import Path

from prg.loader import load_engagement
from prg.legal import build_legal_appendix, build_markdown_section
from prg.models import Engagement, Finding

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample_findings.yaml"


def test_appendix_applicable_when_data_exposed_present():
    eng = load_engagement(str(SAMPLE))
    appendix = build_legal_appendix(eng)
    assert appendix.applicable is True
    assert "pii" in appendix.data_categories


def test_appendix_not_applicable_when_no_findings_tagged():
    eng = Engagement.from_dict(
        {
            "engagement": {
                "client_name": "X",
                "project_name": "Y",
                "tester_name": "Z",
                "start_date": "2026-01-01",
                "end_date": "2026-01-02",
            },
            "findings": [
                {
                    "id": "F-01",
                    "title": "Low-risk misconfiguration",
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "description": "No personal data involved.",
                }
            ],
        }
    )
    appendix = build_legal_appendix(eng)
    assert appendix.applicable is False
    assert build_markdown_section(appendix) == ""


def test_all_three_jurisdictions_present_by_default():
    eng = load_engagement(str(SAMPLE))
    appendix = build_legal_appendix(eng)
    assert set(appendix.jurisdiction_notes.keys()) == {"br", "eu", "us"}


def test_jurisdictions_can_be_restricted():
    eng = load_engagement(str(SAMPLE))
    eng.jurisdictions = ["br"]
    appendix = build_legal_appendix(eng)
    assert set(appendix.jurisdiction_notes.keys()) == {"br"}


def test_notification_flag_true_when_critical_or_high_finding_exposes_data():
    eng = load_engagement(str(SAMPLE))
    appendix = build_legal_appendix(eng)
    # F-01 is Critical and tagged with pii/credentials/financial
    assert appendix.notification_flag is True


def test_notification_flag_false_when_only_low_severity_tagged():
    eng = Engagement.from_dict(
        {
            "engagement": {
                "client_name": "X",
                "project_name": "Y",
                "tester_name": "Z",
                "start_date": "2026-01-01",
                "end_date": "2026-01-02",
            },
            "findings": [
                {
                    "id": "F-01",
                    "title": "Low severity, but touches PII",
                    "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                    "description": "d",
                    "data_exposed": ["pii"],
                }
            ],
        }
    )
    appendix = build_legal_appendix(eng)
    assert appendix.applicable is True
    assert appendix.notification_flag is False


def test_markdown_section_includes_finding_ids_per_category():
    eng = load_engagement(str(SAMPLE))
    md = build_markdown_section(build_legal_appendix(eng))
    assert "F-01" in md
    assert "F-02" in md
    assert "LGPD" in md
    assert "GDPR" in md
