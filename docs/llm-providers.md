# Using an LLM

Every command works offline with deterministic rules. An LLM is an optional second pass. It never replaces the rule engine; it refines its output, and anything it returns is validated before use.

## Configuration

| Variable | Meaning |
| --- | --- |
| `APPSEC_AI_PROVIDER` | `none` (default), `openai`, `anthropic`, or `ollama` |
| `APPSEC_AI_MODEL` | Model name. Defaults: `gpt-4o-mini`, `claude-3-5-haiku-latest`, `llama3.1` |
| `APPSEC_AI_API_KEY` | Key for hosted providers. Falls back to `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` |
| `APPSEC_AI_BASE_URL` | Override the endpoint, for example an internal gateway, Azure OpenAI proxy, or vLLM server that speaks the OpenAI API |
| `APPSEC_AI_TIMEOUT` | Request timeout in seconds, default 60 |

`--llm PROVIDER` on a command overrides `APPSEC_AI_PROVIDER` for that run.

```bash
export APPSEC_AI_PROVIDER=openai
export OPENAI_API_KEY=...            # from your secrets manager, not your shell history
appsec-ai triage semgrep.json osv.json

# Keep everything on your machine
ollama pull llama3.1
appsec-ai threat-model --llm ollama --text "Django API, Celery workers, Postgres, S3 uploads"
```

## What is sent, per command

| Command | Sent to the model | What the model can change |
| --- | --- | --- |
| `config-check` | Nothing. No LLM support by design | n/a |
| `triage` | Cluster summaries: rule, title, severity, file paths and lines, package and version, advisory IDs, current verdict and fix. Source code and scanner snippets are not included | Verdict, rationale, fix text. It cannot mark a committed secret as a false positive, cannot change severity, and unknown cluster IDs are ignored |
| `report` | Engagement metadata, finding IDs, titles, severities, statuses, and the first 400 characters of each impact field | Executive summary text only. Findings, scores, and the remediation plan are never model written |
| `threat-model` | Your description or model file, and the list of threats already generated | For text input, the component list (validated against the schema, with a keyword fallback). Up to 8 extra threats, each tied to an existing element and a valid STRIDE letter |
| `sigma` | Your behaviour description | A behaviour spec that is compiled into a rule and validated. If validation fails the tool falls back to the built-in templates |

Before any text goes to a hosted provider it passes through `appsec_ai.redact`, which masks AWS keys, GitHub and Slack tokens, OpenAI style keys, JWTs, PEM private keys, and `password=` or `token:` style assignments. Redaction is a safety net. It is not a reason to send secrets on purpose. Ollama input is not redacted because it stays local.

## Failure behaviour

A timeout, an HTTP error, or an answer that is not valid JSON never fails the command. You get the deterministic result and a `warning:` line on stderr explaining what was skipped. Missing API keys are the exception: they exit with code 2 so a misconfigured CI job is noticed.

## Adding a provider

Subclass `HTTPLLM` in `src/appsec_ai/llm.py`, implement `complete(system, prompt)`, and register it in `get_client`. Tests inject a fake transport, so no test touches the network. The test suite also blocks sockets globally and asserts that no module outside `llm.py` imports a network library.
