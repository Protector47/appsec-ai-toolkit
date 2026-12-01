"""Render config-check results as text, JSON, Markdown, or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter

from .. import __version__
from ..severity import Severity
from .base import Issue

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _md(text: str) -> str:
    text = text.replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    # Escape emphasis markers outside inline code spans.
    parts = text.split("`")
    for i in range(0, len(parts), 2):
        parts[i] = parts[i].replace("*", "\\*").replace("_", "\\_")
    return "`".join(parts)


def summary(issues: list[Issue]) -> str:
    counts = Counter(i.severity for i in issues)
    return ", ".join(f"{counts.get(s, 0)} {s.label.lower()}" for s in sorted(Severity, reverse=True))


def to_text(issues: list[Issue], scanned: dict[str, str]) -> str:
    lines = [f"Scanned {len(scanned)} file(s): " + ", ".join(f"{k} ({v})" for k, v in scanned.items())]
    for i in issues:
        lines.append(f"[{i.severity.label.upper():8}] {i.rule_id} {i.file}:{i.line} {i.title}")
        lines.append(f"           evidence: {i.evidence}")
        lines.append(f"           fix:      {i.fix}")
    lines.append(f"{len(issues)} issue(s): {summary(issues)}")
    return "\n".join(lines) + "\n"


def to_json(issues: list[Issue], scanned: dict[str, str]) -> str:
    return json.dumps({"scanned": scanned, "issues": [i.to_dict() for i in issues]}, indent=2) + "\n"


def to_markdown(issues: list[Issue], scanned: dict[str, str]) -> str:
    out = [
        "# Config hardening results",
        "",
        f"Files scanned: {len(scanned)}. Issues: {len(issues)} ({summary(issues)}).",
        "",
    ]
    if issues:
        out += ["| Severity | Rule | Location | Issue | Fix |", "| --- | --- | --- | --- | --- |"]
        for i in issues:
            out.append(f"| {i.severity.label} | {i.rule_id} | `{i.file}:{i.line}` | {_md(i.title)} | {_md(i.fix)} |")
        out.append("")
    return "\n".join(out)


def to_sarif(issues: list[Issue], scanned: dict[str, str]) -> str:
    rules: dict[str, dict] = {}
    for i in issues:
        rules.setdefault(
            i.rule_id,
            {
                "id": i.rule_id,
                "name": i.title,
                "shortDescription": {"text": i.title},
                "help": {"text": i.fix},
                "properties": {
                    "security-severity": {
                        Severity.CRITICAL: "9.5",
                        Severity.HIGH: "8.0",
                        Severity.MEDIUM: "5.5",
                        Severity.LOW: "3.0",
                        Severity.INFO: "0.0",
                    }[i.severity]
                },
            },
        )
    results = [
        {
            "ruleId": i.rule_id,
            "level": _SARIF_LEVEL[i.severity],
            "message": {"text": f"{i.title}. {i.evidence}. Fix: {i.fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": i.file}, "region": {"startLine": i.line}}}],
        }
        for i in issues
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "appsec-ai config-check",
                        "version": __version__,
                        "informationUri": "https://github.com/Protector47/appsec-ai-toolkit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


FORMATS = {"text": to_text, "json": to_json, "markdown": to_markdown, "sarif": to_sarif}
