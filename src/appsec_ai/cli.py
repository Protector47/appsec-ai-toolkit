"""Command line entry point: `appsec-ai <tool> ...`."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from . import __version__
from .llm import LLMClient, LLMError, get_client
from .severity import Severity

SEVERITIES = [s.label.lower() for s in Severity]


def _sev(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _llm(args: argparse.Namespace) -> LLMClient:
    return get_client(getattr(args, "llm", None))


def _add_llm(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--llm",
        metavar="PROVIDER",
        choices=["none", "openai", "anthropic", "ollama"],
        help="LLM provider (default: $APPSEC_AI_PROVIDER or none). Input is redacted before sending "
        "to hosted providers.",
    )


def cmd_config_check(args: argparse.Namespace) -> int:
    from .configcheck import check_paths
    from .configcheck.output import FORMATS

    issues, scanned = check_paths(
        [Path(p) for p in args.paths], kind=args.kind, min_severity=args.min_severity, ignore=args.ignore or []
    )
    if not scanned:
        print("no supported config files found", file=sys.stderr)
    _write(FORMATS[args.format](issues, scanned), args.output)
    if args.fail_on is not None and any(i.severity >= args.fail_on for i in issues):
        return 1
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    from .triage import load, triage
    from .triage.render import FORMATS

    findings = []
    for p in args.files:
        findings += load(Path(p), args.input_format)
    result = triage(findings, _llm(args), min_severity=args.min_severity)
    for w in result.warnings:
        print(f"warning: {w}", file=sys.stderr)
    _write(FORMATS[args.format](result), args.output)
    if args.fail_on is not None and any(
        c.severity >= args.fail_on and c.verdict != "likely_false_positive" for c in result.clusters
    ):
        return 1
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .report import executive_summary, load, to_html, to_markdown

    data = load(Path(args.findings))
    summary, warnings = executive_summary(data, _llm(args))
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    _write(to_markdown(data, summary), args.output)
    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(to_html(data, summary), encoding="utf-8")
        print(f"wrote {args.html}", file=sys.stderr)
    return 0


def cmd_threat_model(args: argparse.Namespace) -> int:
    from .threatmodel import build, from_text, load
    from .threatmodel.render import FORMATS

    if args.text:
        model = from_text(args.text, name=args.name or "System")
    elif args.model:
        model = load(Path(args.model))
    else:
        raise SystemExit("threat-model: give a model file or --text")
    if args.name:
        model.name = args.name
    tm = build(model, _llm(args))
    for w in tm.warnings:
        print(f"warning: {w}", file=sys.stderr)
    _write(FORMATS[args.format](tm), args.output)
    return 0


def cmd_sigma(args: argparse.Namespace) -> int:
    from .sigma import from_description, from_spec_file, sigma_check, validate

    date = dt.date.fromisoformat(args.date) if args.date else None
    drafts = from_spec_file(Path(args.spec), date) if args.spec else [from_description(args.describe, _llm(args), date)]
    status = 0
    texts = []
    for d in drafts:
        for n in d.notes:
            print(f"note: {n}", file=sys.stderr)
        errors = validate(d.rule)
        for e in errors:
            print(f"error: {d.rule.get('title')}: {e}", file=sys.stderr)
            status = 1
        text = d.to_yaml()
        if args.check:
            ok, out = sigma_check(text)
            if ok is None:
                print(f"note: {out}", file=sys.stderr)
            elif not ok:
                print(f"error: sigma check failed for {d.rule.get('title')}:\n{out}", file=sys.stderr)
                status = 1
            else:
                print(f"sigma check passed: {d.rule.get('title')}", file=sys.stderr)
        texts.append(text)
    _write("---\n".join(texts), args.output)
    return status


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="appsec-ai",
        description=(
            "Defensive AppSec helpers. Every command reads files or text you provide and never sends traffic to "
            "any target system. The only network call is to the LLM provider you opt into."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("config-check", help="flag misconfigurations in your own config files")
    c.add_argument("paths", nargs="+", help="files or directories")
    c.add_argument(
        "--kind",
        choices=["nginx", "dockerfile", "kubernetes", "compose", "aws-iam-policy", "sshd"],
        help="force a file type instead of auto detection",
    )
    c.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    c.add_argument("--min-severity", type=_sev, default=Severity.INFO, metavar="|".join(SEVERITIES))
    c.add_argument("--ignore", action="append", metavar="RULE_ID", help="skip a rule (repeatable)")
    c.add_argument("--fail-on", type=_sev, metavar="SEVERITY", help="exit 1 if any issue is at or above this level")
    c.add_argument("-o", "--output")
    c.set_defaults(func=cmd_config_check)

    t = sub.add_parser("triage", help="de-duplicate, cluster, and rank existing scanner output")
    t.add_argument("files", nargs="+", help="semgrep, osv-scanner, trivy JSON, or SARIF files")
    t.add_argument("--input-format", choices=["semgrep", "osv", "trivy", "sarif"], help="skip auto detection")
    t.add_argument("--format", choices=["markdown", "json"], default="markdown")
    t.add_argument("--min-severity", type=_sev, default=Severity.INFO, metavar="|".join(SEVERITIES))
    t.add_argument(
        "--fail-on",
        type=_sev,
        metavar="SEVERITY",
        help="exit 1 if a cluster at or above this level is not a likely false positive",
    )
    t.add_argument("-o", "--output")
    _add_llm(t)
    t.set_defaults(func=cmd_triage)

    r = sub.add_parser("report", help="generate a VAPT report from a findings YAML or JSON file")
    r.add_argument("findings")
    r.add_argument("-o", "--output", help="Markdown output path (default: stdout)")
    r.add_argument("--html", help="also write a self-contained HTML report here")
    _add_llm(r)
    r.set_defaults(func=cmd_report)

    m = sub.add_parser("threat-model", help="STRIDE threat model from an architecture description")
    m.add_argument("model", nargs="?", help="YAML/JSON model, or a .md/.txt description")
    m.add_argument("--text", help="short plain-text description instead of a file")
    m.add_argument("--name", help="system name")
    m.add_argument("--format", choices=["markdown", "json"], default="markdown")
    m.add_argument("-o", "--output")
    _add_llm(m)
    m.set_defaults(func=cmd_threat_model)

    s = sub.add_parser("sigma", help="draft a Sigma detection rule")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--describe", metavar="TEXT", help="describe the behaviour to detect")
    g.add_argument("--spec", metavar="FILE", help="behaviour spec YAML (one or more documents)")
    s.add_argument("--check", action="store_true", help="also run `sigma check` if sigma-cli is installed")
    s.add_argument("--date", help="rule date (YYYY-MM-DD), default today")
    s.add_argument("-o", "--output")
    _add_llm(s)
    s.set_defaults(func=cmd_sigma)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
