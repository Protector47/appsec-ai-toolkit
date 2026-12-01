import datetime as dt
import shutil

import pytest
import yaml

from appsec_ai.sigma import SpecError, build_rule, from_description, from_spec_file, generator, sigma_check, validate
from appsec_ai.sigma.templates import TEMPLATES

from .conftest import FakeLLM

DAY = dt.date(2026, 12, 1)
HAS_SIGMA = shutil.which("sigma") is not None


def test_build_rule_shape():
    rule = build_rule(
        {
            "title": "T",
            "logsource": {"product": "aws", "service": "cloudtrail"},
            "match": {"eventName": "X"},
            "contains": {"userAgent": ["a", "b"]},
            "exclude": {"userIdentity.arn": "arn:aws:iam::1:role/ci"},
            "attack": ["t1078.004"],
            "level": "High",
        },
        DAY,
    )
    assert list(rule)[:4] == ["title", "id", "status", "description"]
    assert rule["detection"]["selection"] == {"eventName": "X", "userAgent|contains": ["a", "b"]}
    assert rule["detection"]["condition"] == "selection and not filter_main"
    assert rule["tags"] == ["attack.t1078.004"] and rule["level"] == "high" and rule["date"] == "2026-12-01"
    assert validate(rule) == []


def test_ids_are_stable():
    spec = {"title": "Same", "logsource": {"product": "x"}, "match": {"a": 1}}
    assert build_rule(spec, DAY)["id"] == build_rule(dict(spec), DAY)["id"]


def test_contains_all_modifier():
    rule = build_rule(
        {"title": "T", "logsource": {"product": "x"}, "contains": {"cmd": ["a", "b"]}, "contains_all": True}, DAY
    )
    assert "cmd|contains|all" in rule["detection"]["selection"]


@pytest.mark.parametrize(
    ("spec", "msg"),
    [
        ({}, "title"),
        ({"title": "t"}, "logsource"),
        ({"title": "t", "logsource": {"product": "x"}}, "at least one"),
        ({"title": "t", "logsource": {"product": "x"}, "match": {"a": 1}, "level": "urgent"}, "level"),
        (
            {"title": "t", "logsource": {"product": "x"}, "match": {"a": 1}, "attack": ["credential access"]},
            "technique",
        ),
    ],
)
def test_build_rule_errors(spec, msg):
    with pytest.raises(SpecError, match=msg):
        build_rule(spec, DAY)


def test_validate_catches_common_mistakes():
    bad = {
        "title": "t",
        "id": "nope",
        "status": "beta",
        "level": "urgent",
        "logsource": {"os": "x"},
        "detection": {"sel": {"a": 1}, "condition": "selection or 1 of filter_*"},
        "tags": ["Attack T1000"],
    }
    errs = " ".join(validate(bad))
    for part in ("UUID", "status", "level", "logsource", "'selection'", "filter_*", "namespace"):
        assert part in errs


def test_template_library_rules_validate():
    for t in TEMPLATES:
        spec = {k: v for k, v in t.items() if k != "keywords"}
        assert validate(build_rule(spec, DAY)) == [], t["title"]


@pytest.mark.parametrize(
    ("text", "title"),
    [
        ("powershell running a base64 encoded command", "PowerShell started with an encoded command"),
        ("AWS console login without MFA", "AWS console login without MFA"),
        ("someone stopped cloudtrail logging", "AWS CloudTrail logging stopped or deleted"),
        ("kubectl exec into a production pod", "Kubernetes exec into a pod"),
        ("okta mfa factor deactivated for a user", "Okta MFA factor deactivated or reset"),
        ("nginx spawned a bash shell on linux", "Shell spawned by a web server process on Linux"),
    ],
)
def test_template_matching(text, title):
    d = from_description(text, date=DAY)
    assert d.source == "template" and d.rule["title"] == title


def test_no_template_match():
    with pytest.raises(SpecError, match="no built-in template"):
        from_description("the coffee machine is broken", date=DAY)


def test_llm_draft_used_when_valid():
    spec = {
        "title": "Refund issued to a different card than the purchase",
        "logsource": {"product": "shop", "service": "audit"},
        "match": {"event": "refund.issued", "card_match": False},
        "level": "high",
        "attack": ["T1657"],
    }
    d = from_description("refund to a card that differs from the purchase card", FakeLLM([spec]), DAY)
    assert d.source == "llm" and validate(d.rule) == []
    assert "Drafted from" in d.rule["description"]


def test_llm_bad_draft_falls_back_to_template():
    d = from_description("powershell encoded command", FakeLLM([{"title": "x"}]), DAY)
    assert d.source == "template" and any("LLM draft skipped" in n for n in d.notes)
    d = from_description("powershell encoded command", FakeLLM(error="quota"), DAY)
    assert d.source == "template"


def test_spec_file(examples):
    drafts = from_spec_file(examples / "sigma" / "specs.yaml", DAY)
    assert len(drafts) == 2
    for d in drafts:
        assert validate(d.rule) == []
        assert yaml.safe_load(d.to_yaml()) == d.rule


def test_sigma_check_skips_when_missing(monkeypatch):
    monkeypatch.setattr(generator.shutil, "which", lambda name: None)
    ok, msg = sigma_check("title: x")
    assert ok is None and "not installed" in msg


@pytest.mark.skipif(not HAS_SIGMA, reason="sigma-cli not installed")
def test_sigma_check_real(examples):
    for d in from_spec_file(examples / "sigma" / "specs.yaml", DAY):
        ok, out = sigma_check(d.to_yaml())
        assert ok, out
    ok, _ = sigma_check(
        "title: x\nid: nope\nlogsource: {product: a}\ndetection: {s: {a: 1}, condition: s}\nlevel: bogus\n"
    )
    assert ok is False
