<p align="center">
  <img src="assets/banner.svg" alt="AppSec AI Toolkit" width="100%">
</p>

# AppSec AI Toolkit

[![CI](https://github.com/Protector47/appsec-ai-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/appsec-ai-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

Most of an AppSec engineer's week is not finding bugs. It is reading a Dockerfile someone pasted into a ticket, wading through 400 scanner hits to find the six that matter, turning test notes into a report a CFO can read, running the same threat modelling session for the tenth service, and writing the detection that should have existed before the incident.

This toolkit automates those parts. It is one CLI, `appsec-ai`, with five commands:

| Command | Input you already have | What you get |
| --- | --- | --- |
| `config-check` | nginx, Dockerfile, Kubernetes, docker compose, AWS IAM policy, sshd_config files | Misconfigurations with severity, line number, and the exact fix. Text, JSON, Markdown, or SARIF |
| `triage` | semgrep, osv-scanner, trivy JSON, or any SARIF | De-duplicated, clustered, ranked work queue with likely false positives called out and a concrete fix per cluster |
| `report` | A findings file (YAML or JSON) | A VAPT report in Markdown and self-contained HTML: executive summary, CVSS v3.1 scores, findings, remediation plan |
| `threat-model` | A YAML system model or a paragraph of prose | STRIDE threat model with a Mermaid data flow diagram, mitigations, and verification test cases |
| `sigma` | A behaviour description or a short spec | A draft Sigma rule, validated, and checked with `sigma check` when sigma-cli is installed |

Every command works offline with deterministic rules. If you configure an LLM (OpenAI compatible, Anthropic, or a local Ollama model), it refines the result: better triage rationale, a leadership-ready summary, system specific threats, rules from free text. The rules engine always runs first and model output is validated before it is used.

## Scope and safety

This is a defensive toolkit. It reads files and text that you give it and writes reports. It does not scan, probe, fuzz, or exploit any system, it generates no payloads, and it sends no traffic to any target. The only outbound connection it can make is to the LLM provider you explicitly configure, and text is passed through a secret redactor before it goes to a hosted provider. A test in the suite fails if any module other than `llm.py` imports a network library.

Run it on your own configs, your own scanner output, and your own engagement notes.

## Demo

<p align="center">
  <img src="assets/demo.svg" alt="Terminal session: config-check, triage, and sigma on the bundled examples" width="100%">
</p>

## Install

```bash
pip install "appsec-ai-toolkit @ git+https://github.com/Protector47/appsec-ai-toolkit@main"
# optional, enables `appsec-ai sigma --check`
pip install sigma-cli
```

Python 3.10 or newer. The only runtime dependency is PyYAML.

## Thirty second tour

Clone the repo to get the example inputs, then:

```bash
git clone https://github.com/Protector47/appsec-ai-toolkit.git && cd appsec-ai-toolkit
pip install -e .

appsec-ai config-check examples/configs/insecure --min-severity high
appsec-ai triage examples/scanner-output/*.json
appsec-ai report examples/report/findings.yaml -o report.md --html report.html
appsec-ai threat-model examples/threat-model/payments-api.yaml -o threat-model.md
appsec-ai sigma --describe "aws console login without mfa" --check
```

Every output from these commands is committed under [examples/output/](examples/output/) so you can read them without running anything.

## Usage

### config-check

```bash
# Auto detect file types under a directory
appsec-ai config-check deploy/ docker/

# Only high and above, fail the build on anything critical
appsec-ai config-check deploy/ --min-severity high --fail-on critical

# SARIF for GitHub code scanning
appsec-ai config-check deploy/ --format sarif -o config-check.sarif

# Force a type and skip a rule you have accepted
appsec-ai config-check site.txt --kind nginx --ignore NGX007
```

Sample output:

```text
[CRITICAL] K8S001 examples/configs/insecure/deployment.yaml:21 Privileged container
           evidence: Deployment/payments-api: api privileged: true
           fix:      Remove `privileged: true`. Grant specific capabilities if truly needed.
[HIGH    ] NGX010 examples/configs/insecure/nginx.conf:25 Alias path traversal (missing trailing slash on location)
           evidence: location /static with alias /srv/app/static/
           fix:      Make the location end with a slash: `location /static/ { alias /srv/app/static/; }`.
```

51 rules across six formats. The full list, with what each one checks, is in [docs/config-rules.md](docs/config-rules.md). Each format ships with an insecure and a hardened example in [examples/configs/](examples/configs/), and the tests require the hardened file to come back clean.

### triage

```bash
semgrep scan --config auto --json -o semgrep.json
osv-scanner scan source -r . --format json > osv.json
trivy image --format json -o trivy.json shop-api:2.4.0

appsec-ai triage semgrep.json osv.json trivy.json -o triage.md
appsec-ai triage *.json --format json --min-severity medium --fail-on high
```

What it does with the 14 findings in the bundled example:

- Merges the repeated semgrep hit and the jinja2 CVE that both osv-scanner and trivy reported (14 raw, 2 duplicates).
- Groups dependency findings by package, so "2 advisories in jinja2 3.1.2" becomes one task: upgrade to 3.1.5.
- Flags the MD5 hit in `tests/` as a likely false positive and the LOW confidence template finding as needs review.
- Puts the committed AWS key first, with "revoke and rotate" as the fix.

`--fail-on` ignores clusters marked as likely false positives, so it is safe to use as a CI gate.

### report

```bash
appsec-ai report findings.yaml -o report.md --html report.html
appsec-ai report findings.yaml --llm openai -o report.md   # model writes the executive summary
```

Severity comes from the CVSS v3.1 vector when you give one (scored with the FIRST formula) or from an explicit `severity`, which wins when business context says the base score is too low. Fixed findings stay in the summary table but drop off the remediation plan. The HTML file is self-contained, prints cleanly, and escapes everything from the input file. The schema is in [docs/input-formats.md](docs/input-formats.md) and a full example is [examples/report/findings.yaml](examples/report/findings.yaml).

### threat-model

```bash
appsec-ai threat-model examples/threat-model/payments-api.yaml -o threat-model.md
appsec-ai threat-model --text "React SPA, Node API, Postgres, S3 uploads, Stripe webhooks, multi tenant" \
  --name "Shop platform"
appsec-ai threat-model design-doc.md --llm ollama --format json
```

Generic threats follow STRIDE per element. Tags on components (`multi-tenant`, `payment`, `webhook`, `upload`, `llm`, `admin`, `pii`, and others) add targeted threats such as cross-tenant access, idempotency and race conditions on money movement, forged webhooks, and prompt injection. Each threat comes with mitigations and test cases written as checks you run against your own test environment, for example "Replay the same transfer request with the same idempotency key; confirm one transfer."

### sigma

```bash
appsec-ai sigma --describe "kubectl exec into a production pod" --check
appsec-ai sigma --spec examples/sigma/specs.yaml -o rules/
appsec-ai sigma --describe "refund issued to a card that differs from the purchase card" --llm openai
```

Without an LLM, descriptions are matched against 17 built-in templates (Windows, Linux, AWS CloudTrail, Okta, Kubernetes audit, web server, GitHub audit). For anything else, write a short behaviour spec; the format is in [docs/input-formats.md](docs/input-formats.md). With an LLM, the model writes a behaviour spec rather than raw Sigma, which is compiled and validated, so a bad answer falls back to templates instead of producing a broken rule.

## Using an LLM

```bash
export APPSEC_AI_PROVIDER=openai          # or anthropic, ollama
export APPSEC_AI_API_KEY=...              # not needed for ollama
export APPSEC_AI_MODEL=gpt-4o-mini        # optional
export APPSEC_AI_BASE_URL=https://llm-gateway.internal/v1   # optional
```

[docs/llm-providers.md](docs/llm-providers.md) lists exactly what each command sends and what the model is allowed to change. Short version: config-check never uses a model; the model cannot dismiss a committed secret, invent findings, or change severities; any answer that fails validation is discarded with a warning and the deterministic result stands.

## CI integration

[examples/github-actions/appsec-ai.yml](examples/github-actions/appsec-ai.yml) is a starting workflow for your own repository: config-check with SARIF upload to code scanning, then semgrep and osv-scanner output triaged into the job summary, with the LLM step driven by repository variables and secrets so it stays off unless you turn it on.

## How it is built

```text
src/appsec_ai/
  cli.py  llm.py  redact.py  severity.py
  configcheck/   triage/   report/   threatmodel/   sigma/
tests/           154 tests, network blocked, LLM calls mocked
examples/        inputs for every command, plus generated outputs
```

Design notes and the pipeline for each command are in [docs/architecture.md](docs/architecture.md).

## Development

```bash
pip install -e ".[dev,sigma]"
python -m pytest -q
ruff check src tests && ruff format --check src tests
bash scripts/check-style.sh       # no em or en dashes anywhere
bash scripts/build-examples.sh    # regenerate examples/output/
```

CI runs the tests on Python 3.10, 3.12, and 3.13, lints with ruff and markdownlint, rejects em and en dashes, checks relative links, lints workflows with actionlint, and fails if the committed example outputs drift from what the code produces. See [CONTRIBUTING.md](CONTRIBUTING.md).

## References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/) and [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Mozilla server side TLS](https://ssl-config.mozilla.org/) and [Mozilla OpenSSH guidelines](https://infosec.mozilla.org/guidelines/openssh)
- [AWS IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document)
- [Microsoft threat modeling (STRIDE)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification) and [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Related Protector47 repos: [appsec-hardening-checklist](https://github.com/Protector47/appsec-hardening-checklist), [secure-design-review-playbook](https://github.com/Protector47/secure-design-review-playbook), [secure-sdlc-playbook](https://github.com/Protector47/secure-sdlc-playbook), [appsec-detection-reference](https://github.com/Protector47/appsec-detection-reference).

## License

MIT. See [LICENSE](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47) · <https://www.protector47.com/>
