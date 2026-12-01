"""Build, validate, and optionally `sigma check` draft Sigma rules."""

from __future__ import annotations

import datetime as dt
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..llm import LLMClient, LLMError, NullLLM
from .templates import TEMPLATES

LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
MODIFIER_KEYS = ("contains", "startswith", "endswith", "re")
NAMESPACE = uuid.UUID("6f1c2f6e-5d1a-4b8e-9a43-0d6c7a1f4747")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class SpecError(ValueError):
    pass


@dataclass
class Draft:
    rule: dict[str, Any]
    source: str  # spec | template | llm
    notes: list[str] = field(default_factory=list)

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.rule, sort_keys=False, allow_unicode=True, width=110)


def _values(v: Any) -> Any:
    if isinstance(v, list):
        return [x for x in v]
    return v


def build_rule(spec: dict[str, Any], date: dt.date | None = None) -> dict[str, Any]:
    """Turn a behaviour spec into a Sigma rule dictionary."""
    if not isinstance(spec, dict) or not spec.get("title"):
        raise SpecError("spec needs a 'title'")
    logsource = {k: str(v) for k, v in (spec.get("logsource") or {}).items() if k in ("category", "product", "service")}
    if not logsource:
        raise SpecError("spec needs a 'logsource' with at least one of category, product, service")

    selection: dict[str, Any] = {}
    for fname, value in (spec.get("match") or {}).items():
        selection[str(fname)] = _values(value)
    for mod in MODIFIER_KEYS:
        for fname, value in (spec.get(mod) or {}).items():
            key = f"{fname}|{mod}"
            if mod in ("contains", "startswith", "endswith") and isinstance(value, list) and spec.get(f"{mod}_all"):
                key += "|all"
            selection[key] = _values(value)
    if not selection:
        raise SpecError("spec needs at least one of: match, contains, startswith, endswith, re")

    detection: dict[str, Any] = {"selection": selection}
    condition = "selection"
    exclude = spec.get("exclude") or {}
    if exclude:
        flt: dict[str, Any] = {}
        for fname, value in exclude.items():
            flt[str(fname)] = _values(value)
        detection["filter_main"] = flt
        condition = "selection and not filter_main"
    detection["condition"] = condition

    level = str(spec.get("level", "medium")).lower()
    if level not in LEVELS:
        raise SpecError(f"level must be one of {', '.join(LEVELS)}")
    tags = []
    for t in spec.get("attack") or []:
        t = str(t).strip().upper()
        if not _TECHNIQUE.match(t):
            raise SpecError(f"attack technique must look like T1234 or T1234.001, got {t!r}")
        tags.append(f"attack.{t.lower()}")
    tags += [str(t).lower() for t in spec.get("tags") or []]

    date = date or dt.date.today()
    rule: dict[str, Any] = {
        "title": str(spec["title"])[:256],
        "id": str(spec.get("id") or uuid.uuid5(NAMESPACE, str(spec["title"]).lower())),
        "status": str(spec.get("status", "experimental")),
        "description": str(spec.get("description") or spec["title"]).strip(),
    }
    if spec.get("references"):
        rule["references"] = [str(r) for r in spec["references"]]
    rule["author"] = str(spec.get("author") or "appsec-ai-toolkit (draft, review before use)")
    rule["date"] = str(spec.get("date") or date.strftime("%Y-%m-%d"))
    if tags:
        rule["tags"] = tags
    rule["logsource"] = logsource
    rule["detection"] = detection
    rule["falsepositives"] = [str(x) for x in spec.get("falsepositives") or ["Unknown, tune after a week in your SIEM"]]
    rule["level"] = level
    return rule


_IDENT = re.compile(r"\b(?!and\b|or\b|not\b|of\b|all\b|them\b)([A-Za-z_][A-Za-z0-9_]*\*?)")


def validate(rule: dict[str, Any]) -> list[str]:
    """Structural checks that catch the common mistakes in hand or model written rules."""
    errs = []
    for key in ("title", "logsource", "detection", "level"):
        if key not in rule:
            errs.append(f"missing '{key}'")
    try:
        uuid.UUID(str(rule.get("id", "")))
    except ValueError:
        errs.append("id must be a UUID")
    if rule.get("status") not in STATUSES:
        errs.append(f"status must be one of {', '.join(STATUSES)}")
    if rule.get("level") not in LEVELS:
        errs.append(f"level must be one of {', '.join(LEVELS)}")
    ls = rule.get("logsource") or {}
    if not isinstance(ls, dict) or not set(ls) & {"category", "product", "service"}:
        errs.append("logsource needs category, product, or service")
    det = rule.get("detection") or {}
    cond = det.get("condition") if isinstance(det, dict) else None
    if not cond:
        errs.append("detection.condition is required")
    else:
        names = {k for k in det if k != "condition"}
        for ident in _IDENT.findall(" ".join(cond) if isinstance(cond, list) else str(cond)):
            if ident.endswith("*"):
                if not any(n.startswith(ident[:-1]) for n in names):
                    errs.append(f"condition pattern {ident} matches no search identifier")
            elif ident not in names:
                errs.append(f"condition references undefined search identifier {ident!r}")
    for t in rule.get("tags") or []:
        if not re.match(r"^[a-z0-9_-]+\.[a-z0-9._-]+$", str(t)):
            errs.append(f"tag {t!r} should be namespace.value in lowercase")
    return errs


def sigma_check(yaml_text: str) -> tuple[bool | None, str]:
    """Run `sigma check` from sigma-cli when installed. Returns (passed, output); None if unavailable."""
    exe = shutil.which("sigma")
    if not exe:
        return None, "sigma-cli not installed; skipped `sigma check`"
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "rule.yml"
        p.write_text(yaml_text, encoding="utf-8")
        proc = subprocess.run([exe, "check", str(p)], capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
    output = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0, output


def match_template(text: str) -> tuple[dict[str, Any] | None, float]:
    words = set(re.findall(r"[a-z0-9./_-]+", text.lower()))
    best, best_score = None, 0.0
    for t in TEMPLATES:
        hits = sum(1 for k in t["keywords"] if k in words or (len(k) > 4 and k in text.lower()))
        score = hits / len(t["keywords"]) + hits * 0.1
        if score > best_score:
            best, best_score = t, score
    return (best, best_score) if best and best_score >= 0.35 else (None, best_score)


LLM_PROMPT = (
    "You help a defender write a detection for their own logs. Convert the described behaviour into a JSON "
    "behaviour spec with keys: title, description, logsource (object with category, product, service per the Sigma "
    "taxonomy), match (field to value or list of values, exact match), contains / startswith / endswith (field to "
    "list of substrings), exclude (field to value for known benign activity), level (informational|low|medium|high|"
    "critical), attack (list of MITRE ATT&CK technique IDs like T1059.001), falsepositives (list). Use real field "
    "names for that log source. Return only the JSON object."
)


def from_description(text: str, llm: LLMClient | None = None, date: dt.date | None = None) -> Draft:
    llm = llm or NullLLM()
    notes: list[str] = []
    if llm.enabled:
        try:
            spec = llm.complete_json(LLM_PROMPT, text)
            rule = build_rule(spec, date)
            if not validate(rule):
                rule["description"] = rule["description"] + f" Drafted from: {text.strip()[:300]}"
                return Draft(rule, "llm", ["Drafted by the configured LLM. Check field names against your log schema."])
            notes.append("LLM draft failed validation; fell back to templates.")
        except (LLMError, SpecError, TypeError, AttributeError) as exc:
            notes.append(f"LLM draft skipped: {str(exc).splitlines()[0]}")
    tpl, _ = match_template(text)
    if tpl is None:
        raise SpecError(
            "no built-in template matches that description. Write a behaviour spec YAML "
            "(see examples/sigma/) or configure an LLM provider."
        )
    spec = {k: v for k, v in tpl.items() if k != "keywords"}
    rule = build_rule(spec, date)
    notes.append(f"Matched built-in template '{tpl['title']}'. Adjust fields to your log pipeline.")
    return Draft(rule, "template", notes)


def from_spec_file(path: Path, date: dt.date | None = None) -> list[Draft]:
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    return [Draft(build_rule(d, date), "spec") for d in docs]
