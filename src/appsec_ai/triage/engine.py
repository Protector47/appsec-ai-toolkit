"""De-duplicate, cluster, rank, and optionally LLM-review scanner findings."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ..llm import LLMClient, LLMError, NullLLM
from ..severity import Severity
from .parsers import RawFinding

NON_PROD_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|testdata|test_data|fixtures?|examples?|samples?|docs?|"
    r"node_modules|vendor|third_party|\.venv|venv)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(spec|test)\.[jt]sx?$",
    re.I,
)
SEVERITY_WEIGHT = {Severity.CRITICAL: 100, Severity.HIGH: 60, Severity.MEDIUM: 25, Severity.LOW: 8, Severity.INFO: 1}
CWE_FIX = {
    "CWE-89": "Use parameterised queries or the ORM query builder; never build SQL with string formatting.",
    "CWE-79": "Encode output for its context (HTML, attribute, JS, URL) and let the template engine autoescape.",
    "CWE-78": "Avoid the shell. Call the program with an argument list and validate inputs against an allowlist.",
    "CWE-22": "Resolve the final path and check it stays under the allowed base directory.",
    "CWE-94": "Do not build templates or code from user input. Pass user data as template variables.",
    "CWE-96": "Do not build templates or code from user input. Pass user data as template variables.",
    "CWE-1336": "Do not build templates from user input. Pass user data as template variables.",
    "CWE-287": "Verify signature, issuer, audience, and expiry on every token. Never disable verification.",
    "CWE-327": "Use SHA-256 or better for integrity, and bcrypt, scrypt, or Argon2id for passwords.",
    "CWE-328": "Use SHA-256 or better for integrity, and bcrypt, scrypt, or Argon2id for passwords.",
    "CWE-798": "Move the credential to a secrets manager, rotate it, and load it at runtime.",
    "CWE-502": "Do not deserialise untrusted data natively (pickle, Java serialization). Use JSON.",
    "CWE-918": "Allowlist outbound destinations and block private and link local ranges after DNS lookup.",
    "CWE-611": "Disable DTDs and external entity resolution in the XML parser.",
    "CWE-352": "Enable CSRF tokens or SameSite cookies plus origin checks on state changing requests.",
    "CWE-601": "Redirect only to relative paths or an allowlist of hosts.",
    "CWE-295": "Keep TLS certificate verification on; pin or trust only the CA you need.",
    "CWE-330": "Use the platform CSPRNG (secrets, crypto.randomBytes, SecureRandom) for tokens and IDs.",
    "CWE-532": "Remove secrets and personal data from log statements; add a redaction filter.",
}
KIND_FIX = {
    "sast": "Fix the flagged pattern at each location; add a regression test that covers the unsafe input.",
    "iac": "Change the resource configuration as the rule describes and re-run the IaC scan.",
    "secret": "Revoke and rotate the credential first, then remove it from the code and the git history.",
}


@dataclass
class Cluster:
    id: str
    kind: str
    title: str
    severity: Severity
    rule: str
    tools: list[str]
    locations: list[str]
    count: int
    package: str = ""
    installed: str = ""
    fix_version: str = ""
    vuln_ids: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    verdict: str = "needs_review"  # likely_true_positive | likely_false_positive | needs_review
    rationale: str = ""
    fix: str = ""
    score: float = 0.0
    source: str = "rules"  # rules | llm

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


def _version_key(v: str) -> tuple:
    parts = re.split(r"[.\-+]", v.lstrip("v"))
    return tuple((0, int(p)) if p.isdigit() else (-1, p) for p in parts)


def _max_version(versions: list[str]) -> str:
    return max(versions, key=_version_key) if versions else ""


def dedupe(findings: list[RawFinding]) -> tuple[list[RawFinding], int]:
    """Merge identical findings reported by several tools or several runs."""
    merged: dict[str, RawFinding] = {}
    tools: dict[str, set[str]] = {}
    for f in findings:
        k = f.key
        if k not in merged:
            merged[k] = f
            tools[k] = {f.tool}
            continue
        cur = merged[k]
        tools[k].add(f.tool)
        cur.severity = max(cur.severity, f.severity)
        cur.fixed = sorted(set(cur.fixed) | set(f.fixed))
        cur.vuln_ids = sorted(set(cur.vuln_ids) | set(f.vuln_ids))
        cur.cwe = sorted(set(cur.cwe) | set(f.cwe))
    out = []
    for k, f in merged.items():
        f.tool = ",".join(sorted(tools[k]))
        out.append(f)
    return out, len(findings) - len(out)


def _cid(*parts: str) -> str:
    return "C-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:8]


def cluster(findings: list[RawFinding]) -> list[Cluster]:
    """SCA findings group by package (one upgrade fixes them all); others group by rule."""
    groups: dict[tuple[str, str], list[RawFinding]] = {}
    for f in findings:
        key = (f.kind, f"{f.package.lower()}@{f.version}") if f.kind == "sca" else (f.kind, f.rule)
        groups.setdefault(key, []).append(f)

    clusters = []
    for (kind, ident), items in groups.items():
        sev = max(i.severity for i in items)
        tools = sorted({t for i in items for t in i.tool.split(",")})
        locations = sorted({f"{i.file}:{i.line}" if i.line else i.file for i in items if i.file})
        if kind == "sca":
            first = items[0]
            ids = sorted({v for i in items for v in i.vuln_ids if v})
            fix_version = _max_version([v for i in items for v in i.fixed])
            unfixed = [i for i in items if not i.fixed]
            fix = (
                f"Upgrade {first.package} from {first.version} to {fix_version} or later."
                if fix_version
                else f"No fixed release of {first.package} is published. "
                "Check if the vulnerable function is reachable, then pin, patch, or replace the package."
            )
            if fix_version and unfixed:
                fix += f" {len(unfixed)} of the advisories have no fix yet and need a separate decision."
            c = Cluster(
                _cid(kind, ident),
                kind,
                f"{len(items)} {'advisory' if len(items) == 1 else 'advisories'} in {first.package} {first.version}",
                sev,
                ident,
                tools,
                locations,
                len(items),
                first.package,
                first.version,
                fix_version,
                ids,
                sorted({c for i in items for c in i.cwe}),
                fix=fix,
            )
        else:
            cwes = sorted({c for i in items for c in i.cwe})
            c = Cluster(
                _cid(kind, ident),
                kind,
                items[0].title,
                sev,
                ident,
                tools,
                locations,
                len(items),
                cwe=cwes,
                fix=KIND_FIX["secret"]
                if kind == "secret"
                else next((CWE_FIX[x] for x in cwes if x in CWE_FIX), KIND_FIX.get(kind, "")),
            )
            if items[0].snippet and kind == "iac":
                c.fix = items[0].snippet
        _heuristic_verdict(c, items)
        clusters.append(c)
    return clusters


def _heuristic_verdict(c: Cluster, items: list[RawFinding]) -> None:
    non_prod = [i for i in items if i.file and NON_PROD_PATH.search(i.file)]
    low_conf = [i for i in items if i.confidence == "LOW"]
    if c.kind == "secret":
        c.verdict, c.rationale = "likely_true_positive", "Treat any committed secret as exposed until rotated."
        if items and len(non_prod) == len(items):
            c.verdict = "needs_review"
            c.rationale = "Only in test or example paths. Confirm the value is a dummy before closing."
        return
    if items and len(non_prod) == len(items):
        c.verdict = "likely_false_positive"
        c.rationale = "Every location is in test, example, docs, or vendored code that does not ship."
        c.fix = "Confirm the code does not ship, then exclude the path in the scanner config instead of fixing it."
    elif items and len(low_conf) == len(items):
        c.verdict = "needs_review"
        c.rationale = "Rule confidence is LOW for every hit. Confirm data flow from untrusted input before fixing."
    elif c.kind == "sca" and not c.fix_version:
        c.verdict, c.rationale = "needs_review", "No fixed version. Reachability decides the priority."
    elif len(c.tools) > 1:
        c.verdict, c.rationale = "likely_true_positive", "Reported independently by more than one tool."
    else:
        c.verdict = "likely_true_positive" if c.severity >= Severity.HIGH else "needs_review"
        c.rationale = c.rationale or "Production path, default rule confidence."


def score(c: Cluster) -> float:
    s = SEVERITY_WEIGHT[c.severity] + min(c.count, 10) * 2
    if c.kind == "secret":
        s += 30
    if c.kind == "sca" and c.fix_version:
        s += 5  # cheap to fix, do it now
    if len(c.tools) > 1:
        s += 5
    if c.verdict == "likely_false_positive":
        s *= 0.2
    elif c.verdict == "needs_review":
        s *= 0.8
    return round(s, 1)


SYSTEM_PROMPT = (
    "You are a senior application security engineer triaging static analysis and dependency scanner results "
    "for the owner of the code. For each cluster decide if it is likely_true_positive, likely_false_positive, "
    "or needs_review, give a one or two sentence rationale grounded in the evidence, and a concrete fix. "
    "Never invent file paths, versions, or CVE IDs. Return a JSON list of objects with keys: "
    "id, verdict, rationale, fix."
)


def llm_review(clusters: list[Cluster], llm: LLMClient, limit: int = 40) -> list[str]:
    """Ask the model to refine verdicts and fixes. Returns warnings, never raises."""
    if not llm.enabled or not clusters:
        return []
    payload = [
        {
            k: v
            for k, v in c.to_dict().items()
            if k
            in (
                "id",
                "kind",
                "title",
                "severity",
                "rule",
                "locations",
                "package",
                "installed",
                "fix_version",
                "vuln_ids",
                "cwe",
                "verdict",
                "rationale",
                "fix",
            )
        }
        for c in clusters[:limit]
    ]
    for p in payload:
        p["locations"] = p["locations"][:10]
    try:
        answer = llm.complete_json(SYSTEM_PROMPT, json.dumps(payload, indent=1))
    except LLMError as exc:
        return [f"LLM review skipped: {exc}"]
    if isinstance(answer, dict):
        answer = answer.get("clusters") or answer.get("results") or []
    by_id = {c.id: c for c in clusters}
    allowed = {"likely_true_positive", "likely_false_positive", "needs_review"}
    applied = 0
    for item in answer if isinstance(answer, list) else []:
        c = by_id.get(str((item or {}).get("id")))
        if not c:
            continue
        verdict = str(item.get("verdict", "")).strip()
        # A model can soften, but cannot dismiss a committed secret.
        if verdict in allowed and not (c.kind == "secret" and verdict == "likely_false_positive"):
            c.verdict = verdict
        if item.get("rationale"):
            c.rationale = str(item["rationale"])[:600]
        if item.get("fix"):
            c.fix = str(item["fix"])[:800]
        c.source = "llm"
        applied += 1
    return [] if applied else ["LLM review returned no usable entries; kept rule-based verdicts."]


@dataclass
class TriageResult:
    clusters: list[Cluster]
    total_input: int
    duplicates_removed: int
    warnings: list[str]


def triage(
    findings: list[RawFinding], llm: LLMClient | None = None, min_severity: Severity = Severity.INFO
) -> TriageResult:
    total = len(findings)
    unique, dupes = dedupe(findings)
    clusters = [c for c in cluster(unique) if c.severity >= min_severity]
    warnings = llm_review(sorted(clusters, key=score, reverse=True), llm or NullLLM())
    for c in clusters:
        c.score = score(c)
    clusters.sort(key=lambda c: (-c.score, c.id))
    return TriageResult(clusters, total, dupes, warnings)
