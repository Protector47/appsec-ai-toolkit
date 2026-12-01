# Contributing

Bug reports, new rules, new parsers, and better threat templates are welcome.

## Scope

This project is defensive. Every feature works on input the user already owns: their config files, their scanner output, their findings, their architecture notes, their log schema. Pull requests that add scanning, probing, fuzzing, or exploitation of any system, or payload generation, will be closed. If a feature would send traffic to anything other than the LLM endpoint the user configured, it does not belong here.

## Development setup

```bash
git clone https://github.com/Protector47/appsec-ai-toolkit.git
cd appsec-ai-toolkit
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,sigma]"
python -m pytest -q
ruff check src tests && ruff format --check src tests
bash scripts/check-style.sh
```

Tests block network sockets. If your test needs a model answer, use `FakeLLM` from `tests/conftest.py` or inject a fake transport into a provider client.

## Adding things

- **Config rule.** Add it to the checker module, document it in [docs/config-rules.md](docs/config-rules.md), and make sure the insecure example triggers it and the hardened example does not.
- **Scanner parser.** Add a function to `triage/parsers.py`, wire it into `detect_format` and `PARSERS`, and add a trimmed real output file as a test fixture. Strip anything sensitive first.
- **Threat template.** Add a `Template` to `threatmodel/library.py`. Test cases must be verification steps a team runs against its own test environment.
- **Sigma template.** Add an entry to `sigma/templates.py` with real field names for the log source. The test suite compiles and validates every template.

If you change a renderer, run `bash scripts/build-examples.sh` and commit the updated files in `examples/output/`. CI fails when they drift.

## Style

- No em dashes or en dashes in code, docs, or commit messages. `scripts/check-style.sh` enforces this.
- Write findings and fixes the way you would in a review comment: what is wrong, why it matters, what to change.
- Keep commits focused and use imperative subject lines, for example `Add trivy secret parser`.
