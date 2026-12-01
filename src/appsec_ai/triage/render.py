"""Triage output formats."""

from __future__ import annotations

import json
from collections import Counter

from .engine import TriageResult

VERDICT_LABEL = {
    "likely_true_positive": "Likely real",
    "likely_false_positive": "Likely false positive",
    "needs_review": "Needs review",
}


def _md(text: str) -> str:
    """Keep scanner text from being read as HTML or breaking tables."""
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\n", " ")


def to_json(r: TriageResult) -> str:
    return (
        json.dumps(
            {
                "input_findings": r.total_input,
                "duplicates_removed": r.duplicates_removed,
                "clusters": [c.to_dict() for c in r.clusters],
                "warnings": r.warnings,
            },
            indent=2,
        )
        + "\n"
    )


def to_markdown(r: TriageResult) -> str:
    verdicts = Counter(c.verdict for c in r.clusters)
    out = [
        "# Scanner triage",
        "",
        f"{r.total_input} raw findings, {r.duplicates_removed} duplicates removed, {len(r.clusters)} clusters. "
        f"Likely real: {verdicts.get('likely_true_positive', 0)}. Needs review: {verdicts.get('needs_review', 0)}. "
        f"Likely false positive: {verdicts.get('likely_false_positive', 0)}.",
        "",
    ]
    for w in r.warnings:
        out += [f"> Note: {w}", ""]
    out += [
        "## Work queue",
        "",
        "| # | Score | Severity | Kind | Cluster | Hits | Verdict |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for n, c in enumerate(r.clusters, 1):
        title = _md(c.title)
        out.append(
            f"| {n} | {c.score} | {c.severity.label} | {c.kind} | {title} | {c.count} | {VERDICT_LABEL[c.verdict]} |"
        )
    out.append("")
    out += ["## Details", ""]
    for n, c in enumerate(r.clusters, 1):
        out += [f"### {n}. {_md(c.title).rstrip('.:;,!')}", ""]
        out.append(f"- Cluster: `{c.id}` ({c.kind}, rule `{c.rule}`, tools: {', '.join(c.tools)})")
        if c.vuln_ids:
            out.append(f"- Advisories: {', '.join(c.vuln_ids)}")
        if c.cwe:
            out.append(f"- CWE: {', '.join(c.cwe)}")
        shown = c.locations[:8]
        if shown:
            more = f" and {len(c.locations) - len(shown)} more" if len(c.locations) > len(shown) else ""
            out.append(f"- Locations: {', '.join(f'`{x}`' for x in shown)}{more}")
        out.append(
            f"- Verdict: {VERDICT_LABEL[c.verdict]} ({'model' if c.source == 'llm' else 'rules'}). {_md(c.rationale)}"
        )
        out.append(f"- Fix: {_md(c.fix)}")
        out.append("")
    return "\n".join(out)


FORMATS = {"markdown": to_markdown, "json": to_json}
