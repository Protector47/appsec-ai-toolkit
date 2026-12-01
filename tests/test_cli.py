"""End-to-end runs of every command on the shipped examples."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from appsec_ai.cli import main

from .conftest import ROOT


def run(capsys, *argv):
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "appsec-ai 0.1.0" in capsys.readouterr().out


def test_module_entry_point():
    proc = subprocess.run([sys.executable, "-m", "appsec_ai", "--help"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and "config-check" in proc.stdout


def test_config_check_fail_on(capsys, examples):
    code, out, _ = run(capsys, "config-check", str(examples / "configs" / "insecure"), "--fail-on", "high")
    assert code == 1 and "K8S001" in out
    code, _, _ = run(capsys, "config-check", str(examples / "configs" / "hardened"), "--fail-on", "low")
    assert code == 0


def test_config_check_sarif_to_file(capsys, examples, tmp_path):
    out_file = tmp_path / "out" / "results.sarif"
    code, _, err = run(capsys, "config-check", str(examples / "configs"), "--format", "sarif", "-o", str(out_file))
    assert code == 0 and "wrote" in err
    assert json.loads(out_file.read_text())["runs"][0]["results"]


def test_config_check_empty_dir(capsys, tmp_path):
    code, _, err = run(capsys, "config-check", str(tmp_path))
    assert code == 0 and "no supported config files" in err


def test_config_check_bad_severity(capsys, examples):
    with pytest.raises(SystemExit):
        main(["config-check", str(examples), "--min-severity", "spicy"])


def test_triage(capsys, examples):
    files = [str(p) for p in sorted((examples / "scanner-output").glob("*.json"))]
    code, out, _ = run(capsys, "triage", *files, "--format", "json", "--fail-on", "critical")
    assert code == 1  # zlib1g critical cluster needs review, not dismissed
    assert json.loads(out)["duplicates_removed"] == 2
    code, out, _ = run(capsys, "triage", *files, "--min-severity", "high")
    assert code == 0 and out.startswith("# Scanner triage")


def test_triage_llm_requires_key(capsys, examples):
    code, _, err = run(capsys, "triage", str(examples / "scanner-output" / "semgrep.json"), "--llm", "openai")
    assert code == 2 and "API_KEY" in err


def test_triage_bad_input(capsys, tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"hello": 1}')
    code, _, err = run(capsys, "triage", str(p))
    assert code == 2 and "unrecognised" in err


def test_report(capsys, examples, tmp_path):
    md, html = tmp_path / "r.md", tmp_path / "r.html"
    code, _, _ = run(capsys, "report", str(examples / "report" / "findings.yaml"), "-o", str(md), "--html", str(html))
    assert code == 0
    assert md.read_text().startswith("# Web Application and API Security Assessment")
    assert '<section class="finding" id="nw-01">' in html.read_text()


def test_report_invalid(capsys, tmp_path):
    p = tmp_path / "f.yaml"
    p.write_text("engagement: {title: t}\n")
    code, _, err = run(capsys, "report", str(p))
    assert code == 2 and "client" in err


def test_threat_model(capsys, examples):
    code, out, _ = run(capsys, "threat-model", str(examples / "threat-model" / "payments-api.yaml"))
    assert code == 0 and "# Threat model: Northwind payments API" in out
    code, out, _ = run(
        capsys,
        "threat-model",
        "--text",
        "Vue SPA, Flask API, Redis cache, S3 uploads",
        "--name",
        "Uploader",
        "--format",
        "json",
    )
    data = json.loads(out)
    assert data["system"]["name"] == "Uploader" and data["system"]["inferred"]


def test_threat_model_needs_input(capsys):
    with pytest.raises(SystemExit):
        main(["threat-model"])


def test_sigma(capsys, examples):
    code, out, _ = run(capsys, "sigma", "--spec", str(examples / "sigma" / "specs.yaml"), "--date", "2026-12-01")
    assert code == 0
    docs = list(yaml.safe_load_all(out))
    assert len(docs) == 2 and all(d["date"] == "2026-12-01" for d in docs)
    code, out, _ = run(capsys, "sigma", "--describe", "event log cleared on a windows server", "--check")
    assert code == 0 and "Windows security event log cleared" in out


def test_sigma_no_match(capsys):
    code, _, err = run(capsys, "sigma", "--describe", "nothing relevant here")
    assert code == 2 and "no built-in template" in err


def test_package_has_no_network_code_outside_llm_module():
    """Safety invariant: only llm.py may open connections, and only to the configured LLM endpoint."""
    pattern = re.compile(r"^\s*(import|from)\s+(socket|requests|httpx|urllib\.request|http\.client|aiohttp)\b", re.M)
    offenders = []
    for path in (ROOT / "src" / "appsec_ai").rglob("*.py"):
        if path.name != "llm.py" and pattern.search(path.read_text()):
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_no_em_or_en_dashes_in_repo():
    bad = []
    for path in ROOT.rglob("*"):
        if path.is_file() and not ({".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"} & set(path.parts)):
            if path.suffix in {".png", ".gif", ".ico"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "\u2014" in text or "\u2013" in text:
                bad.append(str(Path(path).relative_to(ROOT)))
    assert bad == []
