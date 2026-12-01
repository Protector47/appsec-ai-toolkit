# Input formats

## Scanner output for `triage`

Auto detected. Use `--input-format` to skip detection.

| Format | How to produce it |
| --- | --- |
| semgrep | `semgrep scan --config auto --json -o semgrep.json` |
| osv-scanner | `osv-scanner scan source -r . --format json > osv.json` |
| trivy | `trivy image --format json -o trivy.json IMAGE` or `trivy fs --format json -o trivy.json .` |
| SARIF 2.1.0 | CodeQL, Snyk, Checkov, gitleaks, and most other tools with a SARIF flag |

Pass several files in one run. Findings that refer to the same thing (same rule and location, or the same advisory on the same package version) are merged and the tools that reported them are listed together.

## Findings file for `report`

YAML or JSON. See [examples/report/findings.yaml](../examples/report/findings.yaml) for a full example.

```yaml
engagement:
  title: Web Application Security Assessment   # required
  client: Example Ltd                          # required
  application: Customer portal
  type: Grey box web application assessment
  start: 2026-11-16
  end: 2026-11-27
  version: "1.0"
  prepared_by: Your team
  testers: [Name One, Name Two]
  scope: [https://staging.example.test]
  out_of_scope: [Production]
  methodology: [OWASP WSTG v4.2]
  limitations: Free text.
executive_summary: Optional. If present it is used as written and no LLM is called.
findings:
  - id: EX-01                # default F-001, F-002, ...
    title: Required
    severity: high           # optional when cvss is given; explicit value wins
    cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
    status: open             # open | in-progress | retest-pending | fixed | risk-accepted
    category: "API1:2023 Broken Object Level Authorization"
    cwe: CWE-639
    affected: [GET /v2/accounts/{id}]
    description: Required
    impact: Business impact in plain words
    steps: [Step one, Step two]
    evidence: Raw request and response, shown in a code block
    remediation: Required
    references: [https://owasp.org/...]
```

CVSS v3.0 and v3.1 base vectors are scored with the FIRST formula, including the round up rule. Fix targets default to 7, 30, 90, and 180 days for Critical, High, Medium, and Low.

## System model for `threat-model`

YAML or JSON, or plain text (`.txt`, `.md`, or `--text`). Plain text goes through a keyword parser, or through the LLM when one is configured; review the inferred elements in the output.

```yaml
system: Payments API
description: Optional prose.
components:
  - name: Mobile app
    type: external_entity      # external_entity | process | data_store
    tags: [client, mobile]
  - name: Payments API
    type: process
    tags: [internet-facing, api, auth, payment, multi-tenant]
trust_boundaries:              # optional; flows between boundaries count as crossing
  - name: Internet
    components: [Mobile app]
flows:
  - from: Mobile app
    to: Payments API
    data: transfer requests
    protocol: HTTPS
    crosses_boundary: true     # optional; inferred from trust_boundaries
```

Tags that add targeted threats: `auth`, `identity`, `login`, `jwt`, `api`, `internet-facing`, `admin`, `multi-tenant`, `saas`, `payment`, `financial`, `money`, `webhook`, `upload`, `files`, `object-storage`, `s3`, `blob`, `pii`, `personal-data`, `health`, `url-fetch`, `integration`, `queue`, `event-bus`, `llm`, `ai`, `agent`, `mobile`, `ci`.

Generic threats follow STRIDE per element: external entities get S and R, processes get all six, data stores get T, R, I, D, and flows that cross a boundary or use a plaintext protocol get T, I, D.

## Behaviour spec for `sigma`

One YAML document per rule. Field names are whatever your log source uses.

```yaml
title: Required
description: Optional
logsource: {category: process_creation, product: windows}   # at least one of category, product, service
match:        {EventID: 4688}                 # exact match; a list means any of
contains:     {CommandLine: [" -enc "]}        # also startswith, endswith, re
contains_all: false                           # true adds |all to list modifiers
exclude:      {ParentImage: "C:\\Tools\\agent.exe"}
level: high                                   # informational | low | medium | high | critical
attack: [T1059.001]
falsepositives: [Known admin scripts]
references: [https://example.test/runbook]
status: experimental
```

Any Sigma modifier can be written directly in a key, for example `match: {"beneficiary.age_minutes|lt": 10}` or `exclude: {"DestinationIp|cidr": ["10.0.0.0/8"]}`. Rule IDs are UUIDv5 values derived from the title, so regenerating a rule keeps its ID stable.
