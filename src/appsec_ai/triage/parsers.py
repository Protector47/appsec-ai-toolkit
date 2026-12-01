"""Normalise output from semgrep, osv-scanner, trivy, and generic SARIF."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..severity import Severity


@dataclass
class RawFinding:
    tool: str
    kind: str  # sast | sca | iac | secret
    rule: str
    title: str
    severity: Severity
    file: str = ""
    line: int = 0
    package: str = ""
    version: str = ""
    fixed: list[str] = field(default_factory=list)
    vuln_ids: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    confidence: str = ""
    snippet: str = ""

    @property
    def key(self) -> str:
        """Identity used for de-duplication across tools."""
        if self.kind == "sca":
            ids = sorted(self.vuln_ids) or [self.rule]
            primary = next((i for i in ids if i.startswith("CVE-")), ids[0])
            return f"sca|{self.package.lower()}|{self.version}|{primary}"
        return f"{self.kind}|{self.rule}|{self.file}|{self.line}"


def _semgrep(data: dict[str, Any]) -> list[RawFinding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = meta.get("cwe") or []
        cwe = [cwe] if isinstance(cwe, str) else list(cwe)
        out.append(
            RawFinding(
                tool="semgrep",
                kind="secret" if "secret" in r.get("check_id", "").lower() else "sast",
                rule=r.get("check_id", "unknown"),
                title=(extra.get("message") or r.get("check_id", "")).strip().split("\n")[0][:200],
                severity=Severity.parse(extra.get("severity"), Severity.MEDIUM),
                file=r.get("path", ""),
                line=int((r.get("start") or {}).get("line", 0)),
                cwe=[c.split(":")[0].strip() for c in cwe],
                confidence=str(meta.get("confidence", "")).upper(),
                snippet=(extra.get("lines") or "")[:300],
            )
        )
    return out


def _osv_severity(vuln: dict[str, Any], groups: list[dict[str, Any]]) -> Severity:
    for g in groups:
        if vuln.get("id") in g.get("ids", []) and g.get("max_severity"):
            try:
                return Severity.from_cvss(float(g["max_severity"]))
            except ValueError:
                pass
    ds = (vuln.get("database_specific") or {}).get("severity")
    return Severity.parse(ds, Severity.MEDIUM)


def _osv_fixed(vuln: dict[str, Any], package: str) -> list[str]:
    fixed = []
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name", package) != package:
            continue
        for rng in aff.get("ranges", []):
            fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return fixed


def _osv(data: dict[str, Any]) -> list[RawFinding]:
    out = []
    for res in data.get("results", []):
        src = (res.get("source") or {}).get("path", "")
        for pkg in res.get("packages", []):
            p = pkg.get("package") or {}
            groups = pkg.get("groups") or []
            for v in pkg.get("vulnerabilities", []):
                out.append(
                    RawFinding(
                        tool="osv-scanner",
                        kind="sca",
                        rule=v.get("id", ""),
                        title=(v.get("summary") or v.get("id", "")).strip()[:200],
                        severity=_osv_severity(v, groups),
                        file=src,
                        package=p.get("name", ""),
                        version=p.get("version", ""),
                        fixed=_osv_fixed(v, p.get("name", "")),
                        vuln_ids=sorted({v.get("id", ""), *v.get("aliases", [])} - {""}),
                    )
                )
    return out


def _trivy(data: dict[str, Any]) -> list[RawFinding]:
    out = []
    for res in data.get("Results") or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            out.append(
                RawFinding(
                    tool="trivy",
                    kind="sca",
                    rule=v.get("VulnerabilityID", ""),
                    title=(v.get("Title") or v.get("VulnerabilityID", ""))[:200],
                    severity=Severity.parse(v.get("Severity"), Severity.MEDIUM),
                    file=target,
                    package=v.get("PkgName", ""),
                    version=v.get("InstalledVersion", ""),
                    fixed=[x.strip() for x in str(v.get("FixedVersion") or "").split(",") if x.strip()],
                    vuln_ids=[v.get("VulnerabilityID", "")],
                    cwe=list(v.get("CweIDs") or []),
                )
            )
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            out.append(
                RawFinding(
                    tool="trivy",
                    kind="iac",
                    rule=m.get("ID") or m.get("AVDID", ""),
                    title=(m.get("Title") or m.get("Message", ""))[:200],
                    severity=Severity.parse(m.get("Severity"), Severity.MEDIUM),
                    file=target,
                    line=int(((m.get("CauseMetadata") or {}).get("StartLine")) or 0),
                    snippet=m.get("Resolution", ""),
                )
            )
        for s in res.get("Secrets") or []:
            out.append(
                RawFinding(
                    tool="trivy",
                    kind="secret",
                    rule=s.get("RuleID", "secret"),
                    title=s.get("Title", "Secret"),
                    severity=Severity.parse(s.get("Severity"), Severity.HIGH),
                    file=target,
                    line=int(s.get("StartLine") or 0),
                )
            )
    return out


def _sarif(data: dict[str, Any]) -> list[RawFinding]:
    out = []
    level = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}
    for run in data.get("runs", []):
        tool = ((run.get("tool") or {}).get("driver") or {}).get("name", "sarif")
        for r in run.get("results", []):
            loc = (r.get("locations") or [{}])[0].get("physicalLocation") or {}
            out.append(
                RawFinding(
                    tool=tool,
                    kind="sast",
                    rule=r.get("ruleId", "unknown"),
                    title=((r.get("message") or {}).get("text") or "")[:200],
                    severity=level.get(r.get("level", "warning"), Severity.MEDIUM),
                    file=(loc.get("artifactLocation") or {}).get("uri", ""),
                    line=int((loc.get("region") or {}).get("startLine", 0)),
                )
            )
    return out


def detect_format(data: Any) -> str:
    if isinstance(data, dict):
        if "runs" in data and "version" in data:
            return "sarif"
        if "Results" in data or data.get("SchemaVersion"):
            return "trivy"
        results = data.get("results")
        if isinstance(results, list):
            if results and isinstance(results[0], dict) and "packages" in results[0]:
                return "osv"
            if results and isinstance(results[0], dict) and "check_id" in results[0]:
                return "semgrep"
            if "errors" in data or "paths" in data:
                return "semgrep"
            return "osv"
    raise ValueError("unrecognised scanner output; expected semgrep, osv-scanner, trivy JSON, or SARIF")


PARSERS = {"semgrep": _semgrep, "osv": _osv, "trivy": _trivy, "sarif": _sarif}


def load(path: Path, fmt: str | None = None) -> list[RawFinding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    fmt = fmt or detect_format(data)
    return PARSERS[fmt](data)
