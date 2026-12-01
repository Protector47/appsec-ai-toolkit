"""Threat model output: Markdown with a Mermaid DFD, or JSON."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict

from .engine import ThreatModel
from .library import STRIDE

SHAPES = {"external_entity": ('["', '"]'), "process": ('(["', '"])'), "data_store": ('[("', '")]')}


def _md(text: str) -> str:
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").rstrip()


def _node(name: str) -> str:
    return "n_" + re.sub(r"[^A-Za-z0-9]", "_", name)


def mermaid(tm: ThreatModel) -> str:
    lines = ["flowchart LR"]
    in_boundary = set()
    for b, members in tm.system.boundaries.items():
        lines.append(f'  subgraph {_node(b)}["{b}"]')
        for m in members:
            e = tm.system.element(m)
            if e:
                o, c = SHAPES[e.type]
                lines.append(f"    {_node(e.name)}{o}{e.name}{c}")
                in_boundary.add(e.name)
        lines.append("  end")
    for e in tm.system.elements:
        if e.name not in in_boundary:
            o, c = SHAPES[e.type]
            lines.append(f"  {_node(e.name)}{o}{e.name}{c}")
    for f in tm.system.flows:
        label = (f.data or "data").replace('"', "'")
        if f.protocol:
            label += f" ({f.protocol})"
        arrow = "-.->" if f.crosses_boundary else "-->"
        lines.append(f'  {_node(f.source)} {arrow}|"{label}"| {_node(f.target)}')
    return "\n".join(lines)


def to_markdown(tm: ThreatModel) -> str:
    m = tm.system
    sev = Counter(t.severity for t in tm.threats)
    out = [f"# Threat model: {m.name}", ""]
    if m.description:
        out += [m.description, ""]
    if m.inferred:
        out += [
            "> Components and flows were inferred from a text description. Check them against the real "
            "architecture before relying on this model.",
            "",
        ]
    for w in tm.warnings:
        out += [f"> Note: {w}", ""]
    out += [
        "## Data flow diagram",
        "",
        "Dashed arrows cross a trust boundary.",
        "",
        "```mermaid",
        mermaid(tm),
        "```",
        "",
    ]
    out += ["## Elements", "", "| Element | Type | Tags |", "| --- | --- | --- |"]
    for e in m.elements:
        out.append(f"| {e.name} | {e.type.replace('_', ' ')} | {', '.join(e.tags) or 'none'} |")
    out += [
        "",
        "## Summary",
        "",
        f"{len(tm.threats)} threats: "
        + ", ".join(f"{sev.get(s, 0)} {s.lower()}" for s in ("Critical", "High", "Medium", "Low"))
        + ".",
        "",
        "| STRIDE | Count |",
        "| --- | --- |",
    ]
    by_cat = Counter(t.stride for t in tm.threats)
    for k, v in STRIDE.items():
        out.append(f"| {v} | {by_cat.get(k, 0)} |")
    out += ["", "## Threats", "", "| ID | Severity | STRIDE | Element | Threat |", "| --- | --- | --- | --- | --- |"]
    for t in tm.threats:
        out.append(f"| [{t.id}](#{t.id.lower()}) | {t.severity} | {t.category} | {t.element} | {t.title} |")
    out += [""]
    for t in tm.threats:
        src = " (model suggested)" if t.source == "llm" else ""
        out += [
            f'<a id="{t.id.lower()}"></a>',
            "",
            f"### {t.id}: {_md(t.title)}{src}",
            "",
            f"{t.category} on {t.element} ({t.element_type.replace('_', ' ')}). Severity: {t.severity}.",
            "",
            _md(t.description),
            "",
            "Mitigations:",
            "",
            *[f"- {_md(x)}" for x in t.mitigations],
            "",
        ]
        if t.tests:
            out += ["Test cases:", "", *[f"- [ ] {_md(x)}" for x in t.tests], ""]
    return "\n".join(out)


def to_json(tm: ThreatModel) -> str:
    return (
        json.dumps(
            {
                "system": {
                    "name": tm.system.name,
                    "description": tm.system.description,
                    "inferred": tm.system.inferred,
                    "elements": [asdict(e) for e in tm.system.elements],
                    "flows": [asdict(f) for f in tm.system.flows],
                },
                "threats": [t.to_dict() for t in tm.threats],
                "warnings": tm.warnings,
            },
            indent=2,
        )
        + "\n"
    )


FORMATS = {"markdown": to_markdown, "json": to_json}
