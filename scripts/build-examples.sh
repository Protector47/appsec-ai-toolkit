#!/usr/bin/env bash
# Regenerates examples/output/ from the example inputs. CI runs this and fails on any diff.
set -euo pipefail
cd "$(dirname "$0")/.."
out=examples/output
mkdir -p "$out"
export APPSEC_AI_PROVIDER=none

appsec-ai config-check examples/configs/insecure --format markdown -o "$out/config-check.md"
appsec-ai config-check examples/configs/insecure --format sarif -o "$out/config-check.sarif"
appsec-ai triage examples/scanner-output/semgrep.json examples/scanner-output/osv-scanner.json \
  examples/scanner-output/trivy.json -o "$out/triage.md"
appsec-ai report examples/report/findings.yaml -o "$out/vapt-report.md" --html "$out/vapt-report.html"
appsec-ai threat-model examples/threat-model/payments-api.yaml -o "$out/threat-model-payments-api.md"
appsec-ai threat-model examples/threat-model/support-chatbot.txt --name "Support chatbot" \
  -o "$out/threat-model-support-chatbot.md"
appsec-ai sigma --spec examples/sigma/specs.yaml --date 2026-12-01 -o "$out/sigma-from-spec.yml"
appsec-ai sigma --describe "PowerShell launched with an encoded command" --date 2026-12-01 \
  -o "$out/sigma-powershell-encoded.yml"
