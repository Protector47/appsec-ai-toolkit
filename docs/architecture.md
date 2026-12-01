# Architecture

```text
src/appsec_ai/
  cli.py            argparse entry point, one sub-command per tool
  llm.py            provider clients (OpenAI compatible, Anthropic, Ollama), JSON parsing
  redact.py         secret masking applied before hosted LLM calls
  severity.py       shared Critical/High/Medium/Low/Info scale and CVSS banding
  configcheck/      file type detection, one rule module per format, text/JSON/Markdown/SARIF output
  triage/           scanner parsers, de-duplication, clustering, ranking, LLM review, renderers
  report/           findings schema and validation, CVSS v3.1 calculator, Markdown and HTML renderers
  threatmodel/      system model, keyword parser, STRIDE library, generator, Mermaid DFD output
  sigma/            behaviour spec compiler, template library, validator, sigma-cli integration
```

## Design rules

1. Deterministic first. Every command produces a complete, useful result with no LLM. The LLM pass is an overlay on that result, so turning it off never removes a feature.
2. Model output is data, not instructions. It is parsed as JSON, checked against a schema, and dropped if it does not fit. A model cannot invent a cluster ID, an element name, or a STRIDE category; it cannot dismiss a committed secret; it cannot write findings into a report.
3. Local inputs only. The tools read files and text you pass in. No module except `llm.py` imports a network library, and a test enforces that. `llm.py` only talks to the provider endpoint you configure, and refuses non-HTTP URLs.
4. Output that drops into existing workflows: SARIF for code scanning, Markdown for pull requests and wikis, JSON for scripts, self-contained HTML for clients, Sigma YAML for SIEM pipelines.

## Triage pipeline

```text
semgrep.json -+
osv.json  ----+-> parse -> normalise -> de-duplicate -> cluster -> heuristic verdict -> optional LLM review -> score -> render
trivy.json ---+
```

- De-duplication key: `kind|rule|file|line` for code findings, `sca|package|version|primary CVE` for dependency findings, so the same CVE reported by osv-scanner and trivy merges.
- Clustering: dependency findings group by package and version, because one upgrade closes all of them. Code findings group by rule.
- Heuristics: every hit in tests, examples, docs, or vendored code means likely false positive; all hits at LOW rule confidence means needs review; no fixed version means needs review; reported by more than one tool means likely real.
- Score: severity weight, plus hit count, plus a bump for secrets, cheap upgrades, and multi-tool agreement, scaled down for needs review and likely false positive.

## Threat model pipeline

```text
YAML model --------------+
text -> keyword parser --+-> SystemModel -> STRIDE per element + tag templates -> optional LLM additions -> Markdown / JSON
text -> LLM extraction --+ (validated, falls back to keywords)
```

## Sigma pipeline

```text
spec YAML -------------------+
description -> template match +-> behaviour spec -> compile -> validate -> optional `sigma check` -> YAML
description -> LLM spec ------+ (falls back to templates if invalid)
```

The LLM writes a behaviour spec, not raw Sigma, so the compiler controls the rule structure and the validator always runs.
