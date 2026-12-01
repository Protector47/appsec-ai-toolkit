import json

import pytest

from appsec_ai.threatmodel import ModelError, build, from_dict, from_text, generate, load
from appsec_ai.threatmodel.library import LIBRARY, PER_ELEMENT
from appsec_ai.threatmodel.render import mermaid, to_json, to_markdown

from .conftest import FakeLLM


@pytest.fixture
def model(examples):
    return load(examples / "threat-model" / "payments-api.yaml")


def test_library_is_consistent():
    seen = set()
    for t in LIBRARY:
        assert t.id not in seen
        seen.add(t.id)
        # Generic templates must respect STRIDE per element; tagged ones are targeted on purpose.
        assert t.tags or any(t.stride in PER_ELEMENT[a] for a in t.applies_to), t.id
        assert t.mitigations and t.tests


def test_load_yaml_model(model):
    assert model.name == "Northwind payments API"
    assert len(model.elements) == 7 and len(model.flows) == 6
    crossing = {f.name for f in model.flows if f.crosses_boundary}
    assert crossing == {"Mobile app to Payments API", "Payment processor to Payments API"}


def test_stride_per_element(model):
    threats = generate(model)
    generic = {t.id for t in LIBRARY if not t.tags}
    for t in threats:
        if t.template in generic:
            assert t.stride in PER_ELEMENT[t.element_type]
    db = {t.stride for t in threats if t.element == "Accounts DB"}
    assert db <= {"T", "R", "I", "D"} and "I" in db
    ext = {t.stride for t in threats if t.element == "Customer"}
    assert ext <= {"S", "R"}
    assert any(t.template == "TM-I13" for t in threats if t.element == "Mobile app")


def test_tag_driven_threats(model):
    titles = {t.template: t for t in generate(model) if t.element == "Payments API"}
    assert {"TM-T10", "TM-E10", "TM-S11"} <= set(titles)
    assert titles["TM-T10"].severity == "Critical"
    assert titles["TM-E01"].severity == "High"  # internet-facing raises S and E
    assert any(t.template == "TM-S12" and t.element == "Payment processor" for t in generate(model))
    assert any(t.template == "TM-I11" and t.element == "Accounts DB" for t in generate(model))


def test_flow_threats_only_for_boundary_or_plaintext(model):
    threats = generate(model)
    flows = {t.element for t in threats if t.element_type == "data_flow"}
    assert "Mobile app to Payments API" in flows
    assert "Payments API to Transfer events" in flows  # TCP is plaintext
    assert "Payments API to Accounts DB" not in flows
    tcp = [t for t in threats if t.element == "Payments API to Transfer events" and t.stride == "I"]
    assert tcp[0].severity == "High"


def test_ids_sorted_by_severity(model):
    threats = generate(model)
    assert [t.id for t in threats][:2] == ["T001", "T002"]
    order = ["Critical", "High", "Medium", "Low"]
    assert [order.index(t.severity) for t in threats] == sorted(order.index(t.severity) for t in threats)


def test_invalid_models():
    with pytest.raises(ModelError):
        from_dict({"components": []})
    with pytest.raises(ModelError) as exc:
        from_dict({"system": "x", "components": [{"name": "a", "type": "robot"}], "flows": [{"from": "a", "to": "b"}]})
    assert "type must be" in str(exc.value) and "unknown component" in str(exc.value)


def test_text_fallback(examples):
    m = load(examples / "threat-model" / "support-chatbot.txt")
    names = {e.name for e in m.elements}
    assert {
        "Web frontend",
        "API service",
        "Primary database",
        "Object storage",
        "LLM provider",
        "Admin console",
    } <= names
    api = m.element("API service")
    assert {"multi-tenant", "upload"} <= set(api.tags)
    tm = build(m)
    templates = {t.template for t in tm.threats}
    assert {"TM-E10", "TM-I12", "TM-T11", "TM-E11"} <= templates
    assert m.inferred


def test_text_with_no_keywords_still_works():
    m = from_text("A thing that does stuff.")
    assert any(e.type == "process" for e in m.elements)
    assert generate(m)


def test_llm_extraction_and_augmentation():
    extracted = {
        "system": "Clinic portal",
        "description": "d",
        "components": [
            {"name": "Patient", "type": "external_entity", "tags": ["client"]},
            {"name": "Portal API", "type": "process", "tags": ["api", "pii", "internet-facing"]},
            {"name": "Records DB", "type": "data_store", "tags": ["database", "pii"]},
        ],
        "flows": [
            {"from": "Patient", "to": "Portal API", "data": "records", "protocol": "HTTPS", "crosses_boundary": True},
            {"from": "Portal API", "to": "Records DB"},
        ],
    }
    extra = [
        {
            "element": "Portal API",
            "stride": "I",
            "title": "Appointment notes visible to front desk staff",
            "description": "Role model too coarse.",
            "severity": "High",
            "mitigations": ["Field level roles"],
            "tests": ["Log in as front desk and open a visit note; expect 403."],
        },
        {"element": "Nonexistent", "stride": "S", "title": "dropped"},
        {"element": "Records DB", "stride": "Q", "title": "dropped"},
    ]
    llm = FakeLLM([extracted, extra])
    tm = build(from_text("patients book visits through a portal"), llm)
    assert tm.system.name == "Clinic portal"
    added = [t for t in tm.threats if t.source == "llm"]
    assert len(added) == 1 and added[0].title.startswith("Appointment notes")
    assert len(llm.calls) == 2
    assert tm.warnings == []


def test_llm_bad_extraction_falls_back():
    llm = FakeLLM([{"system": "x", "components": [{"name": "a", "type": "robot"}]}, []])
    tm = build(from_text("React frontend and a Django API with PostgreSQL"), llm)
    assert any("keyword parser" in w for w in tm.warnings)
    assert tm.system.element("API service")


def test_llm_not_used_for_extraction_on_structured_models(model):
    llm = FakeLLM(error="down")
    tm = build(model, llm)
    assert len(llm.calls) == 1  # augmentation only
    assert any("augmentation skipped" in w for w in tm.warnings)


def test_renderers(model):
    tm = build(model)
    diagram = mermaid(tm)
    assert diagram.startswith("flowchart LR") and 'subgraph n_Internet["Internet"]' in diagram
    assert "-.->" in diagram and '[("Accounts DB")]' in diagram
    md = to_markdown(tm)
    assert "```mermaid" in md and "## Threats" in md and "- [ ] " in md
    data = json.loads(to_json(tm))
    assert len(data["threats"]) == len(tm.threats)
