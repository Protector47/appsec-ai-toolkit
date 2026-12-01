"""Build the VAPT report as Markdown and self-contained HTML."""

from __future__ import annotations

import html
import json
import re
from collections import Counter

from ..llm import LLMClient, LLMError, NullLLM
from ..severity import Severity
from .model import Finding, ReportData

SLA_DAYS = {Severity.CRITICAL: 7, Severity.HIGH: 30, Severity.MEDIUM: 90, Severity.LOW: 180, Severity.INFO: None}
COLORS = {
    Severity.CRITICAL: "#7f1d1d",
    Severity.HIGH: "#c2410c",
    Severity.MEDIUM: "#b45309",
    Severity.LOW: "#1d4ed8",
    Severity.INFO: "#475569",
}
ORDER = sorted(Severity, reverse=True)


def open_findings(d: ReportData) -> list[Finding]:
    return [f for f in d.findings if f.status not in ("fixed",)]


def overall_rating(d: ReportData) -> Severity:
    active = [f.severity for f in open_findings(d) if f.status != "risk-accepted"]
    return max(active) if active else Severity.INFO


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _article_phrase(text: str) -> str:
    phrase = text if text[:2].isupper() else text[:1].lower() + text[1:]
    return ("an " if phrase[:1].lower() in "aeiou" else "a ") + phrase


def deterministic_summary(d: ReportData) -> str:
    e = d.engagement
    counts = Counter(f.severity for f in d.findings)
    active = [f for f in open_findings(d) if f.status != "risk-accepted"]
    rating = overall_rating(d)
    window = f" between {e.start} and {e.end}" if e.start and e.end else ""
    target = e.application or "the in-scope application"
    breakdown = ", ".join(f"{counts[s]} {s.label.lower()}" for s in ORDER if counts.get(s))
    parts = [
        f"{e.client} engaged the assessment team for {_article_phrase(e.assessment_type)} of {target}{window}.",
        f"The assessment identified {_plural(len(d.findings), 'finding')}" + (f" ({breakdown})." if breakdown else "."),
    ]
    if active:
        top = [f for f in active if f.severity >= Severity.HIGH][:3] or active[:3]
        verb = "remains" if len(active) == 1 else "remain"
        parts.append(f"{len(active)} {verb} open. The overall residual risk is rated {rating.label.lower()}.")
        parts.append("The issues that matter most are: " + "; ".join(f"{f.title} ({f.id})" for f in top) + ".")
        if any(f.severity == Severity.CRITICAL for f in active):
            parts.append("Critical findings should be fixed or mitigated within 7 days, before the next release.")
    else:
        parts.append("No findings remain open that carry unaccepted risk.")
    cats = Counter(f.category for f in d.findings if f.category)
    if cats and cats.most_common(1)[0][1] >= 2:
        common, n = cats.most_common(1)[0]
        parts.append(f"{n} findings fall under {common}, which points to a systemic gap rather than one-off bugs.")
    return " ".join(parts)


SYSTEM_PROMPT = (
    "You write the executive summary of a penetration test report for a non-technical leadership audience. "
    "Use only the facts supplied. Do not invent findings, numbers, systems, or dates. Plain language, "
    "two short paragraphs, no headings, no marketing tone, no em dashes or en dashes."
)


def executive_summary(d: ReportData, llm: LLMClient | None = None) -> tuple[str, list[str]]:
    if d.executive_summary:
        return d.executive_summary, []
    base = deterministic_summary(d)
    llm = llm or NullLLM()
    if not llm.enabled:
        return base, []
    facts = {
        "engagement": d.engagement.__dict__,
        "overall_rating": overall_rating(d).label,
        "draft": base,
        "findings": [
            {"id": f.id, "title": f.title, "severity": f.severity.label, "status": f.status, "impact": f.impact[:400]}
            for f in d.findings
        ],
    }
    try:
        text = llm.complete(SYSTEM_PROMPT, json.dumps(facts, default=str)).strip()
    except LLMError as exc:
        return base, [f"LLM summary skipped: {exc}"]
    if not text:
        return base, ["LLM returned an empty summary; used the template."]
    return text.replace("\u2014", ",").replace("\u2013", "-"), []


_URL = re.compile(r"(?<![<(])\bhttps?://[^\s<>)]+")


def _md(text: str) -> str:
    """Escape HTML and table pipes, and wrap bare URLs so Markdown linters and renderers agree."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    return _URL.sub(lambda m: f"<{m.group(0)}>", text)


def _sla(f: Finding) -> str:
    if f.status == "fixed":
        return "Closed"
    if f.status == "risk-accepted":
        return "Risk accepted"
    days = SLA_DAYS[f.severity]
    return f"{days} days" if days else "Best effort"


def to_markdown(d: ReportData, summary: str) -> str:
    e = d.engagement
    m = _md
    counts = Counter(f.severity for f in d.findings)
    rows = [
        ("Client", e.client),
        ("Application", e.application),
        ("Assessment type", e.assessment_type),
        ("Testing window", f"{e.start} to {e.end}" if e.start or e.end else ""),
        ("Testers", ", ".join(e.testers)),
        ("Prepared by", e.prepared_by),
        ("Report version", e.report_version),
        ("Overall risk", overall_rating(d).label),
    ]
    out = [f"# {m(e.title)}", "", "| Field | Value |", "| --- | --- |"]
    out += [f"| {k} | {m(v)} |" for k, v in rows if v]
    out.append("")

    out += ["## Executive summary", "", m(summary), ""]
    out += ["### Findings by severity", "", "| Severity | Count | Open |", "| --- | --- | --- |"]
    for s in ORDER:
        n_open = sum(1 for f in open_findings(d) if f.severity == s)
        out.append(f"| {s.label} | {counts.get(s, 0)} | {n_open} |")
    out.append("")

    out += ["## Scope and approach", ""]
    for label, items in (("In scope", e.scope), ("Out of scope", e.out_of_scope), ("Methodology", e.methodology)):
        if items:
            out += [f"{label}:", "", *[f"- {m(i)}" for i in items], ""]
    if e.limitations:
        out += ["Limitations:", "", m(e.limitations), ""]
    out += [
        "Severity uses the CVSS v3.1 base score where a vector is given (Critical 9.0 to 10.0, High 7.0 to 8.9, "
        "Medium 4.0 to 6.9, Low 0.1 to 3.9). Where the tester set a severity explicitly, it reflects business "
        "context and takes precedence over the base score.",
        "",
    ]

    out += [
        "## Findings summary",
        "",
        "| ID | Title | Severity | CVSS | Status | Fix within |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in d.findings:
        cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "n/a"
        out.append(
            f"| [{m(f.id)}](#{f.id.lower()}) | {m(f.title)} | {f.severity.label} | {cvss} | {f.status} | {_sla(f)} |"
        )
    out.append("")

    fence = "`" * 3
    out += ["## Detailed findings", ""]
    for f in d.findings:
        out += [f'<a id="{html.escape(f.id.lower())}"></a>', "", f"### {m(f.id)}: {m(f.title)}", ""]
        meta = [f"- Severity: {f.severity.label}"]
        if f.cvss_vector:
            meta.append(f"- CVSS: {f.cvss_score:.1f} (`{f.cvss_vector}`)")
        meta.append(f"- Status: {f.status}")
        if f.category:
            meta.append(f"- Category: {m(f.category)}")
        if f.cwe:
            meta.append(f"- CWE: {m(f.cwe)}")
        if f.affected:
            meta.append("- Affected: " + ", ".join(f"`{a}`" for a in f.affected))
        out += [*meta, ""]
        out += ["#### Description", "", m(f.description), ""]
        if f.impact:
            out += ["#### Impact", "", m(f.impact), ""]
        if f.steps:
            out += ["#### Steps to reproduce", "", *[f"{i}. {m(s)}" for i, s in enumerate(f.steps, 1)], ""]
        if f.evidence:
            out += ["#### Evidence", "", fence + "text", f.evidence.replace(fence, "'''"), fence, ""]
        out += ["#### Remediation", "", m(f.remediation), ""]
        if f.references:
            out += ["#### References", "", *[f"- {m(r)}" for r in f.references], ""]

    out += ["## Remediation plan", "", "| Priority | Finding | Target |", "| --- | --- | --- |"]
    for f in [x for x in d.findings if x.status not in ("fixed", "risk-accepted")]:
        out.append(f"| {f.severity.label} | {m(f.id)}: {m(f.title)} | {_sla(f)} from report date |")
    out += [
        "",
        "Retest each fix and update the finding status. Risk-accepted items need a named owner and an expiry date.",
        "",
    ]
    return "\n".join(out)


CSS = """
body{font:15px/1.55 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#0f172a;
max-width:960px;margin:2rem auto;padding:0 1rem}
h1{border-bottom:3px solid #0f172a;padding-bottom:.4rem}h2{margin-top:2.2rem;border-bottom:1px solid #cbd5e1}
table{border-collapse:collapse;width:100%;margin:.8rem 0}
th,td{border:1px solid #cbd5e1;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f1f5f9}.sev{color:#fff;padding:.1rem .5rem;border-radius:4px;font-size:.85em;white-space:nowrap}
pre{background:#0f172a;color:#e2e8f0;padding:.8rem;overflow:auto;border-radius:6px}code{font-size:.92em}
.finding{border:1px solid #cbd5e1;border-radius:8px;padding:0 1rem 1rem;margin:1.2rem 0}.meta{color:#334155}
@media print{.finding{page-break-inside:avoid}}
"""


def _e(text: str) -> str:
    return html.escape(text, quote=True)


def _badge(s: Severity) -> str:
    return f'<span class="sev" style="background:{COLORS[s]}">{s.label}</span>'


def _paras(text: str) -> str:
    return "".join(f"<p>{_e(p.strip())}</p>" for p in text.split("\n\n") if p.strip())


def to_html(d: ReportData, summary: str) -> str:
    e = d.engagement
    counts = Counter(f.severity for f in d.findings)
    rows = [
        ("Client", e.client),
        ("Application", e.application),
        ("Assessment type", e.assessment_type),
        ("Testing window", f"{e.start} to {e.end}" if e.start or e.end else ""),
        ("Testers", ", ".join(e.testers)),
        ("Prepared by", e.prepared_by),
        ("Report version", e.report_version),
    ]
    h = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>{_e(e.title)}</title><style>{CSS}</style></head><body>",
        f"<h1>{_e(e.title)}</h1>",
        "<table>",
    ]
    h += [f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in rows if v]
    h.append(f"<tr><th>Overall risk</th><td>{_badge(overall_rating(d))}</td></tr></table>")
    h += ["<h2>Executive summary</h2>", _paras(summary), "<table><tr><th>Severity</th><th>Count</th><th>Open</th></tr>"]
    for s in ORDER:
        n_open = sum(1 for f in open_findings(d) if f.severity == s)
        h.append(f"<tr><td>{_badge(s)}</td><td>{counts.get(s, 0)}</td><td>{n_open}</td></tr>")
    h.append("</table><h2>Scope and approach</h2>")
    for label, items in (("In scope", e.scope), ("Out of scope", e.out_of_scope), ("Methodology", e.methodology)):
        if items:
            h.append(f"<p><strong>{label}</strong></p><ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>")
    if e.limitations:
        h.append("<p><strong>Limitations</strong></p>" + _paras(e.limitations))
    h += [
        "<h2>Findings summary</h2>",
        "<table><tr><th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Status</th><th>Fix within</th></tr>",
    ]
    for f in d.findings:
        cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "n/a"
        h.append(
            f'<tr><td><a href="#{_e(f.id.lower())}">{_e(f.id)}</a></td><td>{_e(f.title)}</td>'
            f"<td>{_badge(f.severity)}</td><td>{cvss}</td><td>{_e(f.status)}</td><td>{_sla(f)}</td></tr>"
        )
    h += ["</table>", "<h2>Detailed findings</h2>"]
    for f in d.findings:
        h.append(f'<section class="finding" id="{_e(f.id.lower())}"><h3>{_e(f.id)}: {_e(f.title)}</h3>')
        meta = [_badge(f.severity)]
        if f.cvss_vector:
            meta.append(f"CVSS {f.cvss_score:.1f} <code>{_e(f.cvss_vector)}</code>")
        meta.append(f"Status: {_e(f.status)}")
        if f.category:
            meta.append(_e(f.category))
        if f.cwe:
            meta.append(_e(f.cwe))
        h.append('<p class="meta">' + " &middot; ".join(meta) + "</p>")
        if f.affected:
            h.append(
                "<p><strong>Affected</strong></p><ul>"
                + "".join(f"<li><code>{_e(a)}</code></li>" for a in f.affected)
                + "</ul>"
            )
        h.append("<h4>Description</h4>" + _paras(f.description))
        if f.impact:
            h.append("<h4>Impact</h4>" + _paras(f.impact))
        if f.steps:
            h.append("<h4>Steps to reproduce</h4><ol>" + "".join(f"<li>{_e(s)}</li>" for s in f.steps) + "</ol>")
        if f.evidence:
            h.append(f"<h4>Evidence</h4><pre>{_e(f.evidence)}</pre>")
        h.append("<h4>Remediation</h4>" + _paras(f.remediation))
        if f.references:
            h.append(
                "<h4>References</h4><ul>"
                + "".join(
                    f'<li><a href="{_e(r)}">{_e(r)}</a></li>'
                    if r.startswith(("https://", "http://"))
                    else f"<li>{_e(r)}</li>"
                    for r in f.references
                )
                + "</ul>"
            )
        h.append("</section>")
    h += ["<h2>Remediation plan</h2>", "<table><tr><th>Priority</th><th>Finding</th><th>Target</th></tr>"]
    for f in [x for x in d.findings if x.status not in ("fixed", "risk-accepted")]:
        h.append(
            f"<tr><td>{_badge(f.severity)}</td><td>{_e(f.id)}: {_e(f.title)}</td>"
            f"<td>{_sla(f)} from report date</td></tr>"
        )
    h += ["</table>", "</body></html>", ""]
    return "\n".join(h)
