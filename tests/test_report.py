import json

import pytest

from appsec_ai.report import FindingsError, base_score, executive_summary, load, parse, to_html, to_markdown
from appsec_ai.report.cvss import CVSSError
from appsec_ai.severity import Severity

from .conftest import FakeLLM


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_base_scores(vector, score):
    assert base_score(vector) == score


@pytest.mark.parametrize(
    "bad", ["", "AV:N/AC:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]
)
def test_cvss_rejects_bad_vectors(bad):
    with pytest.raises(CVSSError):
        base_score(bad)


def test_load_example(examples):
    d = load(examples / "report" / "findings.yaml")
    assert d.engagement.client.startswith("Northwind")
    assert [f.id for f in d.findings][:3] == ["NW-03", "NW-01", "NW-02"]
    nw01 = next(f for f in d.findings if f.id == "NW-01")
    assert nw01.cvss_score == 6.5 and nw01.severity is Severity.HIGH  # explicit severity wins
    nw03 = d.findings[0]
    assert nw03.severity is Severity.CRITICAL  # from CVSS 9.1


def test_validation_errors_are_collected():
    data = {
        "engagement": {"title": "t", "client": "c"},
        "findings": [
            {"id": "A", "title": "x", "description": "d", "remediation": "r"},
            {"id": "A", "title": "", "description": "d", "remediation": "r", "severity": "high", "status": "weird"},
            {"id": "B", "title": "x", "description": "d", "remediation": "r", "cvss": "CVSS:3.1/AV:Q"},
        ],
    }
    with pytest.raises(FindingsError) as exc:
        parse(data)
    msg = str(exc.value)
    for part in ("give 'severity'", "duplicate id", "'title' is required", "status must be", "missing"):
        assert part in msg


def test_engagement_required():
    with pytest.raises(FindingsError):
        parse({"findings": []})
    with pytest.raises(FindingsError):
        parse([])


def test_json_input(tmp_path):
    p = tmp_path / "f.json"
    p.write_text(
        json.dumps(
            {
                "engagement": {"title": "T", "client": "C"},
                "findings": [{"title": "x", "severity": "low", "description": "d", "remediation": "r"}],
            }
        )
    )
    d = load(p)
    assert d.findings[0].id == "F-001"


def test_deterministic_summary(examples):
    d = load(examples / "report" / "findings.yaml")
    text, warnings = executive_summary(d)
    assert warnings == []
    assert "6 findings (1 critical, 2 high, 1 medium, 2 low)" in text
    assert "5 remain open" in text and "rated critical" in text
    assert "grey box web application and API assessment" in text


def test_summary_from_file_wins(examples):
    d = load(examples / "report" / "findings.yaml")
    d.executive_summary = "Written by the lead."
    assert executive_summary(d, FakeLLM(["ignored"])) == ("Written by the lead.", [])


def test_llm_summary_and_dash_cleanup(examples):
    d = load(examples / "report" / "findings.yaml")
    llm = FakeLLM(["Leadership summary \u2014 with a dash."])
    text, warnings = executive_summary(d, llm)
    assert text == "Leadership summary , with a dash." and warnings == []
    facts = json.loads(llm.calls[0][1])
    assert facts["overall_rating"] == "Critical" and len(facts["findings"]) == 6


def test_llm_summary_failure(examples):
    d = load(examples / "report" / "findings.yaml")
    text, warnings = executive_summary(d, FakeLLM(error="timeout"))
    assert "engaged the assessment team" in text and "timeout" in warnings[0]
    text, warnings = executive_summary(d, FakeLLM([""]))
    assert "engaged" in text and warnings


def test_markdown_report(examples):
    d = load(examples / "report" / "findings.yaml")
    md = to_markdown(d, executive_summary(d)[0])
    for section in (
        "## Executive summary",
        "## Scope and approach",
        "## Findings summary",
        "## Detailed findings",
        "## Remediation plan",
    ):
        assert section in md
    assert "| [NW-03](#nw-03) |" in md
    assert "- <https://portal.northwind.example> (customer portal, staging)" in md
    assert "| Low | n/a | fixed | Closed |" in md
    plan = md.split("## Remediation plan")[1]
    assert "NW-06" not in plan  # fixed items are not on the plan


def test_html_report_escapes_input():
    d = parse(
        {
            "engagement": {"title": "<b>T</b>", "client": "C"},
            "findings": [
                {
                    "id": "X-1",
                    "title": "<script>alert(1)</script>",
                    "severity": "medium",
                    "description": "a & b",
                    "remediation": "r",
                    "references": ["javascript:alert(1)", "https://ok.example"],
                }
            ],
        }
    )
    out = to_html(d, "summary")
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out and "a &amp; b" in out
    assert 'href="javascript:' not in out
    assert '<a href="https://ok.example">' in out
    assert out.startswith("<!doctype html>")
