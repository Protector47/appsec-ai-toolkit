"""Load and validate a findings file for the report generator."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..severity import Severity
from .cvss import CVSSError, base_score

STATUSES = {"open", "fixed", "risk-accepted", "in-progress", "retest-pending"}


class FindingsError(ValueError):
    pass


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    cvss_vector: str = ""
    cvss_score: float | None = None
    status: str = "open"
    category: str = ""
    cwe: str = ""
    affected: list[str] = field(default_factory=list)
    impact: str = ""
    evidence: str = ""
    steps: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class Engagement:
    title: str
    client: str
    application: str = ""
    assessment_type: str = "Application security assessment"
    start: str = ""
    end: str = ""
    report_version: str = "1.0"
    prepared_by: str = ""
    testers: list[str] = field(default_factory=list)
    scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    methodology: list[str] = field(default_factory=list)
    limitations: str = ""


@dataclass
class ReportData:
    engagement: Engagement
    findings: list[Finding]
    executive_summary: str = ""


def _list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def parse(data: dict[str, Any]) -> ReportData:
    if not isinstance(data, dict):
        raise FindingsError("top level must be a mapping with 'engagement' and 'findings'")
    eng = data.get("engagement") or {}
    if not eng.get("title") or not eng.get("client"):
        raise FindingsError("engagement.title and engagement.client are required")
    engagement = Engagement(
        title=_text(eng["title"]),
        client=_text(eng["client"]),
        application=_text(eng.get("application")),
        assessment_type=_text(eng.get("type")) or "Application security assessment",
        start=_text(eng.get("start")),
        end=_text(eng.get("end")),
        report_version=_text(eng.get("version")) or "1.0",
        prepared_by=_text(eng.get("prepared_by")),
        testers=_list(eng.get("testers")),
        scope=_list(eng.get("scope")),
        out_of_scope=_list(eng.get("out_of_scope")),
        methodology=_list(eng.get("methodology")),
        limitations=_text(eng.get("limitations")),
    )
    findings: list[Finding] = []
    seen: set[str] = set()
    errors: list[str] = []
    for n, raw in enumerate(data.get("findings") or [], 1):
        fid = _text(raw.get("id")) or f"F-{n:03d}"
        where = f"finding {fid}"
        if fid in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(fid)
        for req in ("title", "description", "remediation"):
            if not _text(raw.get(req)):
                errors.append(f"{where}: '{req}' is required")
        vector = _text(raw.get("cvss"))
        score = None
        if vector:
            try:
                score = base_score(vector)
            except CVSSError as exc:
                errors.append(f"{where}: {exc}")
        sev_raw = raw.get("severity")
        if sev_raw:
            try:
                sev = Severity.parse(sev_raw)
            except ValueError as exc:
                errors.append(f"{where}: {exc}")
                sev = Severity.INFO
        elif score is not None:
            sev = Severity.from_cvss(score)
        else:
            errors.append(f"{where}: give 'severity' or a 'cvss' vector")
            sev = Severity.INFO
        status = (_text(raw.get("status")) or "open").lower()
        if status not in STATUSES:
            errors.append(f"{where}: status must be one of {', '.join(sorted(STATUSES))}")
        findings.append(
            Finding(
                id=fid,
                title=_text(raw.get("title")),
                severity=sev,
                description=_text(raw.get("description")),
                remediation=_text(raw.get("remediation")),
                cvss_vector=vector,
                cvss_score=score,
                status=status,
                category=_text(raw.get("category")),
                cwe=_text(raw.get("cwe")),
                affected=_list(raw.get("affected")),
                impact=_text(raw.get("impact")),
                evidence=_text(raw.get("evidence")),
                steps=_list(raw.get("steps")),
                references=_list(raw.get("references")),
            )
        )
    if errors:
        raise FindingsError("invalid findings file:\n  " + "\n  ".join(errors))
    findings.sort(key=lambda f: (-f.severity, -(f.cvss_score or 0), f.id))
    return ReportData(engagement, findings, _text(data.get("executive_summary")))


def load(path: Path) -> ReportData:
    text = path.read_text(encoding="utf-8")
    data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    return parse(data)
