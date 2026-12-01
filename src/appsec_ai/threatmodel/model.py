"""System description model and the plain-text fallback parser."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

TYPES = ("external_entity", "process", "data_store")


class ModelError(ValueError):
    pass


@dataclass
class Element:
    name: str
    type: str
    tags: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class Flow:
    source: str
    target: str
    data: str = ""
    protocol: str = ""
    crosses_boundary: bool = False

    @property
    def name(self) -> str:
        return f"{self.source} to {self.target}"


@dataclass
class SystemModel:
    name: str
    description: str = ""
    elements: list[Element] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    boundaries: dict[str, list[str]] = field(default_factory=dict)
    inferred: bool = False

    def element(self, name: str) -> Element | None:
        return next((e for e in self.elements if e.name.lower() == name.lower()), None)


def from_dict(data: dict[str, Any]) -> SystemModel:
    if not isinstance(data, dict) or not data.get("system"):
        raise ModelError("model needs a 'system' name")
    model = SystemModel(name=str(data["system"]), description=str(data.get("description") or "").strip())
    errors = []
    for c in data.get("components") or []:
        t = str(c.get("type", "process")).lower().replace(" ", "_").replace("-", "_")
        if t not in TYPES:
            errors.append(f"component {c.get('name')!r}: type must be one of {', '.join(TYPES)}")
            continue
        model.elements.append(
            Element(str(c["name"]), t, [str(x).lower() for x in c.get("tags") or []], str(c.get("description") or ""))
        )
    for b in data.get("trust_boundaries") or []:
        model.boundaries[str(b["name"])] = [str(x) for x in b.get("components") or []]
    zone = {m: b for b, ms in model.boundaries.items() for m in ms}
    for fl in data.get("flows") or []:
        src, dst = str(fl.get("from", "")), str(fl.get("to", ""))
        for end in (src, dst):
            if not model.element(end):
                errors.append(f"flow {src} -> {dst}: unknown component {end!r}")
        crosses = fl.get("crosses_boundary")
        if crosses is None:
            crosses = zone.get(src) != zone.get(dst)
        model.flows.append(Flow(src, dst, str(fl.get("data") or ""), str(fl.get("protocol") or ""), bool(crosses)))
    if not model.elements:
        errors.append("at least one component is required")
    if errors:
        raise ModelError("invalid system model:\n  " + "\n  ".join(errors))
    return model


# Keyword heuristics for plain-text descriptions. Order matters.
_KEYWORDS: list[tuple[str, str, str, list[str]]] = [
    (r"\b(mobile|ios|android)\b", "Mobile app", "external_entity", ["client", "mobile"]),
    (
        r"\b(spa|react|angular|vue|next\.?js|frontend|front-end|browser|web app)\b",
        "Web frontend",
        "external_entity",
        ["client", "spa"],
    ),
    (r"\b(admin|back.?office|dashboard|support console)\b", "Admin console", "process", ["admin", "auth"]),
    (
        r"\b(api|backend|back-end|service|server|django|flask|fastapi|express|spring|rails|node)\b",
        "API service",
        "process",
        ["api", "internet-facing", "auth"],
    ),
    (
        r"\b(oauth|oidc|sso|okta|auth0|cognito|keycloak|entra|identity provider)\b",
        "Identity provider",
        "external_entity",
        ["identity", "auth"],
    ),
    (
        r"\b(postgres(ql)?|mysql|mariadb|sql server|database|mongodb|dynamodb|db)\b",
        "Primary database",
        "data_store",
        ["database"],
    ),
    (r"\b(redis|memcached|cache)\b", "Cache", "data_store", ["cache"]),
    (r"\b(s3|blob storage|bucket|object storage|gcs)\b", "Object storage", "data_store", ["object-storage"]),
    (r"\b(kafka|rabbitmq|sqs|pub/?sub|queue|event bus)\b", "Message queue", "data_store", ["queue"]),
    (
        r"\b(stripe|adyen|paypal|payment gateway|payment provider|psp)\b",
        "Payment provider",
        "external_entity",
        ["payment"],
    ),
    (r"\b(openai|anthropic|llm|gpt|claude|chatbot|ai assistant)\b", "LLM provider", "external_entity", ["llm", "ai"]),
    (r"\b(sendgrid|ses|smtp|mailgun|email provider)\b", "Email provider", "external_entity", []),
]
_GLOBAL_TAGS = [
    (r"\b(tenant|multi-tenant|saas|organisation|organization)s?\b", "multi-tenant"),
    (r"\b(upload|attachment|file)s?\b", "upload"),
    (r"\bwebhooks?\b", "webhook"),
    (r"\b(pay|payment|transfer|wallet|checkout|refund|balance)s?\b", "payment"),
    (r"\b(pii|personal data|health|patient|kyc|cnic|ssn|passport)\b", "pii"),
    (r"\b(fetch(es)? urls?|url preview|import from url|callback url)\b", "url-fetch"),
    (r"\b(ai agents?|agentic|tool calls?|function calls?|tool use)\b", "agent"),
    (r"\b(openai|anthropic|llm|gpt|claude|chatbot|ai assistant)\b", "llm"),
]


def from_text(text: str, name: str = "System") -> SystemModel:
    """Best effort model from prose. Always review the inferred components."""
    low = text.lower()
    model = SystemModel(name=name, description=text.strip(), inferred=True)
    model.elements.append(Element("User", "external_entity", ["client"]))
    for pattern, ename, etype, tags in _KEYWORDS:
        if re.search(pattern, low) and not model.element(ename):
            model.elements.append(Element(ename, etype, list(tags)))
    if not any(e.type == "process" for e in model.elements):
        model.elements.append(Element("Application", "process", ["api", "internet-facing"]))
    global_tags = [tag for pattern, tag in _GLOBAL_TAGS if re.search(pattern, low)]
    core = (
        next(e for e in model.elements if e.type == "process" and "api" in e.tags)
        if any("api" in e.tags for e in model.elements)
        else next(e for e in model.elements if e.type == "process")
    )
    for tag in global_tags:
        target = core
        if tag == "upload" and model.element("Object storage"):
            model.element("Object storage").tags.append("upload")  # type: ignore[union-attr]
        if tag == "pii":
            for e in model.elements:
                if e.type == "data_store" and "database" in e.tags:
                    e.tags.append("pii")
        if tag == "webhook" and model.element("Payment provider"):
            model.element("Payment provider").tags.append("webhook")  # type: ignore[union-attr]
        if tag not in target.tags:
            target.tags.append(tag)
    clients = [e for e in model.elements if e.type == "external_entity" and "client" in e.tags and e.name != "User"]
    for c in clients or [core]:
        model.flows.append(Flow("User", c.name, "user input", "", True))
        if c is not core:
            model.flows.append(Flow(c.name, core.name, "requests", "HTTPS", True))
    admin = model.element("Admin console")
    if admin:
        model.flows.append(Flow("User", admin.name, "admin actions", "HTTPS", True))
        model.flows.append(Flow(admin.name, core.name, "admin requests", "HTTPS", False))
    for e in model.elements:
        if e.type == "data_store":
            model.flows.append(Flow(core.name, e.name, "reads and writes", "", False))
        elif e.type == "external_entity" and e.name not in ("User",) and "client" not in e.tags:
            model.flows.append(Flow(core.name, e.name, "API calls", "HTTPS", True))
            if "webhook" in e.tags:
                model.flows.append(Flow(e.name, core.name, "webhook events", "HTTPS", True))
    return model


def load(path: Path) -> SystemModel:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yml", ".yaml", ".json"):
        return from_dict(yaml.safe_load(text))
    return from_text(text, name=path.stem.replace("-", " ").replace("_", " ").title())
