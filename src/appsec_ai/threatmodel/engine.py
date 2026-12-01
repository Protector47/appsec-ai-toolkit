"""Generate a STRIDE threat model from a SystemModel."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ..llm import LLMClient, LLMError, NullLLM
from .library import LIBRARY, PER_ELEMENT, STRIDE, Template
from .model import ModelError, SystemModel, from_dict

PLAINTEXT = re.compile(r"(?i)\b(http|ftp|telnet|plain|tcp|smtp)\b(?!s)")
SEV_ORDER = ["Critical", "High", "Medium", "Low"]


@dataclass
class Threat:
    id: str
    element: str
    element_type: str
    stride: str
    category: str
    title: str
    description: str
    severity: str
    mitigations: list[str]
    tests: list[str]
    template: str = ""
    source: str = "library"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ThreatModel:
    system: SystemModel
    threats: list[Threat] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _applies(t: Template, etype: str, tags: set[str]) -> bool:
    """Generic templates follow STRIDE per element. Tagged templates are deliberate
    and apply to the element types they list, e.g. insecure storage on a mobile client."""
    if etype not in t.applies_to:
        return False
    if t.tags:
        return bool(set(t.tags) & tags)
    return t.stride in PER_ELEMENT[etype]


def _fmt(s: str, name: str) -> str:
    return s.replace("{name}", name)


def generate(model: SystemModel) -> list[Threat]:
    threats: list[Threat] = []

    def add(t: Template, name: str, etype: str, severity: str) -> None:
        threats.append(
            Threat(
                "",
                name,
                etype,
                t.stride,
                STRIDE[t.stride],
                _fmt(t.title, name),
                _fmt(t.description, name),
                severity,
                [_fmt(m, name) for m in t.mitigations],
                [_fmt(x, name) for x in t.tests],
                t.id,
            )
        )

    for e in model.elements:
        tags = set(e.tags)
        for t in LIBRARY:
            if _applies(t, e.type, tags):
                sev = t.severity
                if sev == "Medium" and "internet-facing" in tags and t.stride in ("S", "E"):
                    sev = "High"
                add(t, e.name, e.type, sev)
    for fl in model.flows:
        plain = bool(fl.protocol) and PLAINTEXT.search(fl.protocol) is not None
        if not (fl.crosses_boundary or plain):
            continue
        for t in LIBRARY:
            if _applies(t, "data_flow", set()):
                sev = "High" if plain and t.stride in ("T", "I") else t.severity
                add(t, fl.name, "data_flow", sev)
    threats.sort(key=lambda x: (SEV_ORDER.index(x.severity), "STRIDE".index(x.stride), x.element))
    for n, t in enumerate(threats, 1):
        t.id = f"T{n:03d}"
    return threats


EXTRACT_PROMPT = (
    "Convert the system description into JSON with keys: system (string), description (string), components "
    "(list of {name, type: external_entity|process|data_store, tags: list of lowercase tags such as "
    "internet-facing, auth, admin, multi-tenant, payment, webhook, upload, pii, object-storage, queue, llm, mobile, "
    "client}), flows (list of {from, to, data, protocol, crosses_boundary: bool}). Only include components the "
    "description mentions or clearly implies."
)
AUGMENT_PROMPT = (
    "You are a senior application security architect doing STRIDE threat modelling for the system owner. Given the "
    "model and the threats already listed, add up to 8 threats specific to this system that are missing. For each "
    "give: element (an existing component or flow name exactly as given), stride (one letter of STRIDE), title, "
    "description, severity (Critical|High|Medium|Low), mitigations (list), tests (list of verification steps the "
    "owner can run in their own test environment). Return a JSON list."
)


def _model_json(model: SystemModel) -> str:
    return json.dumps(
        {
            "system": model.name,
            "description": model.description,
            "components": [asdict(e) for e in model.elements],
            "flows": [
                {
                    "from": f.source,
                    "to": f.target,
                    "data": f.data,
                    "protocol": f.protocol,
                    "crosses_boundary": f.crosses_boundary,
                }
                for f in model.flows
            ],
        }
    )


def refine_model(model: SystemModel, llm: LLMClient) -> tuple[SystemModel, list[str]]:
    """For plain-text input, let the model extract components. Falls back to keywords."""
    if not (llm.enabled and model.inferred):
        return model, []
    try:
        data = llm.complete_json(EXTRACT_PROMPT, model.description)
        refined = from_dict(data)
        refined.inferred = True
        return refined, []
    except (LLMError, ModelError, KeyError, TypeError, AttributeError) as exc:
        return model, [f"LLM extraction skipped, used keyword parser: {str(exc).splitlines()[0]}"]


def augment(tm: ThreatModel, llm: LLMClient) -> None:
    if not llm.enabled:
        return
    names = {e.name: e.type for e in tm.system.elements} | {f.name: "data_flow" for f in tm.system.flows}
    existing = [{"element": t.element, "stride": t.stride, "title": t.title} for t in tm.threats]
    try:
        answer = llm.complete_json(
            AUGMENT_PROMPT, json.dumps({"model": json.loads(_model_json(tm.system)), "existing": existing})
        )
    except LLMError as exc:
        tm.warnings.append(f"LLM augmentation skipped: {exc}")
        return
    added = 0
    for item in answer if isinstance(answer, list) else []:
        try:
            element, stride = str(item["element"]), str(item["stride"]).upper()[:1]
            sev = str(item.get("severity", "Medium")).capitalize()
        except (KeyError, TypeError):
            continue
        if element not in names or stride not in STRIDE or sev not in SEV_ORDER or not item.get("title"):
            continue
        tm.threats.append(
            Threat(
                "",
                element,
                names[element],
                stride,
                STRIDE[stride],
                str(item["title"])[:200],
                str(item.get("description", ""))[:800],
                sev,
                [str(m)[:300] for m in item.get("mitigations") or []][:6],
                [str(x)[:300] for x in item.get("tests") or []][:6],
                source="llm",
            )
        )
        added += 1
        if added >= 8:
            break
    if not added:
        tm.warnings.append("LLM returned no usable additional threats.")
    tm.threats.sort(key=lambda x: (SEV_ORDER.index(x.severity), "STRIDE".index(x.stride), x.element))
    for n, t in enumerate(tm.threats, 1):
        t.id = f"T{n:03d}"


def build(model: SystemModel, llm: LLMClient | None = None) -> ThreatModel:
    llm = llm or NullLLM()
    model, warnings = refine_model(model, llm)
    tm = ThreatModel(model, generate(model), warnings)
    augment(tm, llm)
    return tm
