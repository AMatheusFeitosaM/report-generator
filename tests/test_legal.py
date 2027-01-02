import copy
from pathlib import Path

import pytest
import yaml
from docx import Document

from prg.legal import build_regulatory_blocks, control_rows, notification_flag
from prg.models import Engagement
from prg.regulations import CONTROLS, REGULATIONS
from prg.report_docx import build_docx
from prg.report_md import build_markdown

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample_findings.yaml"


@pytest.fixture
def data():
    return copy.deepcopy(yaml.safe_load(SAMPLE.read_text(encoding="utf-8")))


def results(eng, key):
    return {r.control: r for r in control_rows(eng, REGULATIONS[key])}


def test_catalog_uses_known_controls():
    for reg in REGULATIONS.values():
        assert set(reg.controls) <= set(CONTROLS)
        # An exemption and its effects must be declared together.
        exemptible = any(c.exemptible for cs in reg.controls.values() for c in cs)
        assert bool(reg.exemption) == exemptible == bool(reg.testing_duty_if_exempt)


def test_rows_report_tested_and_untested_controls(data):
    rows = results(Engagement.from_dict(data), "hipaa")
    assert rows["access_control"].result == "ineffective"
    assert rows["access_control"].findings == ["F-01"]
    assert rows["authentication"].result == "effective"
    assert rows["encryption_at_rest"].result == "not_tested"
    assert "164.312(a)(2)(iv) (Addressable)" in rows["encryption_at_rest"].citations


def test_open_finding_without_control_test_is_a_deficiency(data):
    data["controls_tested"] = []
    assert results(Engagement.from_dict(data), "hipaa")["access_control"].result == "deficiency"


@pytest.mark.parametrize("status", ["Remediated", "False Positive"])
def test_closed_finding_does_not_prove_control_either_way(data, status):
    data["controls_tested"] = []
    data["findings"][0]["status"] = status
    assert results(Engagement.from_dict(data), "hipaa")["access_control"].result == "not_tested"


@pytest.mark.parametrize("result", ["effective", "not_tested"])
def test_control_result_cannot_contradict_open_finding(data, result):
    data["controls_tested"][0]["result"] = result
    with pytest.raises(ValueError, match="F-01"):
        Engagement.from_dict(data)


def test_effective_requires_evidence(data):
    data["controls_tested"][1]["evidence"] = ""
    with pytest.raises(ValueError, match="without evidence"):
        Engagement.from_dict(data)


def test_exemption_changes_duty_and_marks_provisions(data):
    data["engagement"]["regulations"] = ["glba", "nydfs"]
    full = build_markdown(Engagement.from_dict(data))
    assert "requires annual penetration testing" in full
    assert "(exempt)" not in full

    data["engagement"]["exemptions"] = ["glba", "nydfs"]
    eng = Engagement.from_dict(data)
    md = build_markdown(eng)
    assert "requires annual penetration testing" not in md
    assert "314.4(d)(2) (exempt)" in md
    assert "(exempt)" in results(eng, "nydfs")["encryption_at_rest"].citations
    assert "(exempt)" not in results(eng, "nydfs")["authentication"].citations


@pytest.mark.parametrize("exemptions", [["hipaa"], ["glba"]])
def test_exemption_must_exist_for_a_declared_regulation(data, exemptions):
    data["engagement"]["exemptions"] = exemptions
    with pytest.raises(ValueError, match="exemptions"):
        Engagement.from_dict(data)


@pytest.mark.parametrize("field,value", [("regulations", ["lgpd"]), ("jurisdictions", ["br", "us"])])
def test_non_us_frameworks_are_rejected(data, field, value):
    data["engagement"][field] = value
    with pytest.raises(ValueError, match="hipaa"):
        Engagement.from_dict(data)


def test_hipaa_proposed_rule_is_not_presented_as_in_force(data):
    md = build_markdown(Engagement.from_dict(data))
    assert "It is not in force" in md


def test_notification_flag_ignores_low_severity_and_false_positives(data):
    assert notification_flag(Engagement.from_dict(data)) is True
    data["findings"][0]["status"] = "False Positive"
    data["controls_tested"] = []
    assert notification_flag(Engagement.from_dict(data)) is False


def test_no_regulatory_text_without_regulations_or_data(data):
    data["engagement"]["regulations"] = []
    for f in data["findings"]:
        f.pop("data_exposed", None)
    assert build_regulatory_blocks(Engagement.from_dict(data)) == []


def test_docx_and_markdown_carry_the_same_regulatory_text(data, tmp_path):
    eng = Engagement.from_dict(data)
    out = tmp_path / "r.docx"
    build_docx(eng, str(out))
    doc = Document(str(out))
    text = "\n".join(p.text for p in doc.paragraphs)
    text += "\n".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
    md = build_markdown(eng)
    for b in build_regulatory_blocks(eng):
        for piece in [b.text] + [c for row in b.rows for c in row]:
            assert piece in text and piece in md


def test_biometric_note_states_health_and_glba_exclusions(data):
    data["findings"][0]["data_exposed"] = ["biometric"]
    md = build_markdown(Engagement.from_dict(data))
    assert "14/10" in md and "14/25(c)" in md
