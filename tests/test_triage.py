import json

import pytest

from appsec_ai.severity import Severity
from appsec_ai.triage import load, triage
from appsec_ai.triage.engine import dedupe
from appsec_ai.triage.parsers import detect_format
from appsec_ai.triage.render import to_json, to_markdown

from .conftest import FakeLLM


@pytest.fixture
def all_findings(examples):
    out = []
    for name in ("semgrep.json", "osv-scanner.json", "trivy.json"):
        out += load(examples / "scanner-output" / name)
    return out


@pytest.mark.parametrize(
    ("name", "fmt"), [("semgrep.json", "semgrep"), ("osv-scanner.json", "osv"), ("trivy.json", "trivy")]
)
def test_detect_format(examples, name, fmt):
    assert detect_format(json.loads((examples / "scanner-output" / name).read_text())) == fmt


def test_detect_format_rejects_unknown():
    with pytest.raises(ValueError):
        detect_format({"hello": "world"})
    with pytest.raises(ValueError):
        detect_format([1, 2])


def test_semgrep_parse(examples):
    f = load(examples / "scanner-output" / "semgrep.json")
    assert len(f) == 7
    sql = f[0]
    assert (sql.kind, sql.file, sql.line, sql.severity) == ("sast", "app/orders.py", 42, Severity.HIGH)
    assert sql.cwe == ["CWE-89"]
    assert any(x.kind == "secret" for x in f)


def test_osv_parse_uses_group_severity_and_fixed_versions(examples):
    f = load(examples / "scanner-output" / "osv-scanner.json")
    sandbox = next(x for x in f if "CVE-2024-56326" in x.vuln_ids)
    assert sandbox.severity is Severity.HIGH  # 7.8 from groups
    assert sandbox.fixed == ["3.1.5"]
    assert sandbox.package == "jinja2"


def test_trivy_parse_vulns_and_misconfig(examples):
    f = load(examples / "scanner-output" / "trivy.json")
    kinds = sorted(x.kind for x in f)
    assert kinds == ["iac", "sca", "sca", "sca"]
    zlib = next(x for x in f if x.package == "zlib1g")
    assert zlib.fixed == [] and zlib.severity is Severity.CRITICAL


def test_sarif_parse(tmp_path):
    p = tmp_path / "codeql.sarif"
    p.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "CodeQL"}},
                        "results": [
                            {
                                "ruleId": "js/xss",
                                "level": "error",
                                "message": {"text": "XSS"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/a.js"},
                                            "region": {"startLine": 4},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        )
    )
    f = load(p)
    assert (f[0].tool, f[0].rule, f[0].file, f[0].line, f[0].severity) == (
        "CodeQL",
        "js/xss",
        "src/a.js",
        4,
        Severity.HIGH,
    )


def test_dedupe_across_tools(all_findings):
    unique, removed = dedupe(all_findings)
    assert removed == 2  # repeated semgrep hit, jinja2 CVE in both osv-scanner and trivy
    jinja = [u for u in unique if u.package == "jinja2" and "CVE-2024-56326" in u.vuln_ids]
    assert len(jinja) == 1 and jinja[0].tool == "osv-scanner,trivy"


def test_clusters_and_ranking(all_findings):
    r = triage(all_findings)
    assert r.total_input == 14 and r.duplicates_removed == 2
    assert len(r.clusters) == 10
    first = r.clusters[0]
    assert first.kind == "secret" and first.verdict == "likely_true_positive"
    scores = [c.score for c in r.clusters]
    assert scores == sorted(scores, reverse=True)
    jinja = next(c for c in r.clusters if c.package == "jinja2")
    assert jinja.fix_version == "3.1.5" and jinja.count == 2
    assert jinja.tools == ["osv-scanner", "trivy"] and jinja.verdict == "likely_true_positive"
    sql = next(c for c in r.clusters if "formatted-sql" in c.rule)
    assert sql.count == 2 and "parameterised" in sql.fix


def test_heuristics(all_findings):
    r = triage(all_findings)
    md5 = next(c for c in r.clusters if "md5" in c.rule)
    assert md5.verdict == "likely_false_positive"
    assert md5 is r.clusters[-1]
    ssti = next(c for c in r.clusters if "render-template-string" in c.rule)
    assert ssti.verdict == "needs_review" and "LOW" in ssti.rationale
    zlib = next(c for c in r.clusters if c.package == "zlib1g")
    assert zlib.verdict == "needs_review" and "No fixed release" in zlib.fix


def test_min_severity_filter(all_findings):
    r = triage(all_findings, min_severity=Severity.HIGH)
    assert all(c.severity >= Severity.HIGH for c in r.clusters)


def test_llm_review_applies_but_cannot_dismiss_secrets(all_findings):
    base = triage(all_findings)
    secret = next(c for c in base.clusters if c.kind == "secret")
    ssti = next(c for c in base.clusters if "render-template-string" in c.rule)
    llm = FakeLLM(
        [
            [
                {"id": secret.id, "verdict": "likely_false_positive", "rationale": "looks fake"},
                {
                    "id": ssti.id,
                    "verdict": "likely_true_positive",
                    "rationale": "body comes from request.form",
                    "fix": "Use render_template with a static file.",
                },
                {"id": "C-unknown", "verdict": "likely_true_positive"},
            ]
        ]
    )
    r = triage(all_findings, llm)
    s2 = next(c for c in r.clusters if c.id == secret.id)
    t2 = next(c for c in r.clusters if c.id == ssti.id)
    assert s2.verdict == "likely_true_positive"
    assert t2.verdict == "likely_true_positive" and t2.source == "llm" and "static file" in t2.fix
    assert r.warnings == []
    # The prompt carries cluster data, not raw source files.
    payload = json.loads(llm.calls[0][1])
    assert {"id", "verdict", "fix"} <= set(payload[0])


def test_llm_review_failure_falls_back(all_findings):
    r = triage(all_findings, FakeLLM(error="rate limited"))
    assert r.warnings and "rate limited" in r.warnings[0]
    assert all(c.source == "rules" for c in r.clusters)


def test_llm_review_garbage(all_findings):
    r = triage(all_findings, FakeLLM(["not json at all"]))
    assert r.warnings
    r = triage(all_findings, FakeLLM([{"clusters": []}]))
    assert "no usable" in r.warnings[0]


def test_renderers(all_findings):
    r = triage(all_findings)
    md = to_markdown(r)
    assert md.startswith("# Scanner triage")
    assert "&lt;non root user name&gt;" in md
    data = json.loads(to_json(r))
    assert data["input_findings"] == 14 and len(data["clusters"]) == 10
