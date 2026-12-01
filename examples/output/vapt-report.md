# Web Application and API Security Assessment

| Field | Value |
| --- | --- |
| Client | Northwind Payments (fictional) |
| Application | Northwind customer portal and public REST API v2 |
| Assessment type | Grey box web application and API assessment |
| Testing window | 2026-11-16 to 2026-11-27 |
| Testers | A. Khan, S. Raza |
| Prepared by | Protector47 AppSec |
| Report version | 1.0 |
| Overall risk | Critical |

## Executive summary

Northwind Payments (fictional) engaged the assessment team for a grey box web application and API assessment of Northwind customer portal and public REST API v2 between 2026-11-16 and 2026-11-27. The assessment identified 6 findings (1 critical, 2 high, 1 medium, 2 low). 5 remain open. The overall residual risk is rated critical. The issues that matter most are: JWT signature not verified by the reporting service (NW-03); Broken object level authorization on account statements (NW-01); Transfer limit bypass through concurrent requests (NW-02). Critical findings should be fixed or mitigated within 7 days, before the next release.

### Findings by severity

| Severity | Count | Open |
| --- | --- | --- |
| Critical | 1 | 1 |
| High | 2 | 2 |
| Medium | 1 | 1 |
| Low | 2 | 1 |
| Info | 0 | 0 |

## Scope and approach

In scope:

- <https://portal.northwind.example> (customer portal, staging)
- <https://api.northwind.example/v2> (REST API, staging)
- iOS and Android apps, build 4.12 (API traffic only)

Out of scope:

- Production environment
- Third party payment processor
- Denial of service testing

Methodology:

- OWASP Web Security Testing Guide v4.2
- OWASP API Security Top 10 (2023)
- Manual business logic review of transfer and beneficiary flows

Limitations:

Testing ran against staging with synthetic data. Two days were lost to an environment outage, so the reporting module received a lighter review than planned.

Severity uses the CVSS v3.1 base score where a vector is given (Critical 9.0 to 10.0, High 7.0 to 8.9, Medium 4.0 to 6.9, Low 0.1 to 3.9). Where the tester set a severity explicitly, it reflects business context and takes precedence over the base score.

## Findings summary

| ID | Title | Severity | CVSS | Status | Fix within |
| --- | --- | --- | --- | --- | --- |
| [NW-03](#nw-03) | JWT signature not verified by the reporting service | Critical | 9.1 | in-progress | 7 days |
| [NW-01](#nw-01) | Broken object level authorization on account statements | High | 6.5 | open | 30 days |
| [NW-02](#nw-02) | Transfer limit bypass through concurrent requests | High | 5.3 | open | 30 days |
| [NW-04](#nw-04) | Missing rate limiting on OTP verification | Medium | 6.5 | open | 90 days |
| [NW-05](#nw-05) | Verbose error messages expose stack traces | Low | n/a | open | 180 days |
| [NW-06](#nw-06) | Session cookie missing SameSite attribute | Low | n/a | fixed | Closed |

## Detailed findings

<a id="nw-03"></a>

### NW-03: JWT signature not verified by the reporting service

- Severity: Critical
- CVSS: 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
- Status: in-progress
- Category: API2:2023 Broken Authentication
- CWE: CWE-347
- Affected: `reporting-svc /internal/reports`

#### Description

The reporting service decodes the access token without verifying the signature.

#### Impact

Anyone who can reach the service can forge a token with any user or role claim.

#### Remediation

Verify signature, issuer, audience, and expiry with the identity provider's published keys. Reject tokens with alg none. Add a negative test with a tampered token.

<a id="nw-01"></a>

### NW-01: Broken object level authorization on account statements

- Severity: High
- CVSS: 6.5 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
- Status: open
- Category: API1:2023 Broken Object Level Authorization
- CWE: CWE-639
- Affected: `GET /v2/accounts/{accountId}/statements`

#### Description

The statements endpoint checks that the caller is authenticated but does not check that the account belongs to the caller. Account IDs are sequential.

#### Impact

Any customer can download other customers' statements, which include names, balances, and transaction history. This is a reportable personal data breach in most jurisdictions.

#### Steps to reproduce

1. Log in as test customer A and note an account ID owned by test customer B.
2. Request B's statements with A's session.
3. The API returns B's statements with HTTP 200.

#### Evidence

```text
GET /v2/accounts/100482/statements  (session: customer A)
HTTP/1.1 200 OK
{"accountId":100482,"owner":"Customer B","items":[...]}
```

#### Remediation

Enforce ownership in the data access layer: look up the account by ID and owner ID from the session, and return 404 when they do not match. Add an authorization test for every object route. Consider non-sequential public identifiers as defence in depth.

#### References

- <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/>

<a id="nw-02"></a>

### NW-02: Transfer limit bypass through concurrent requests

- Severity: High
- CVSS: 5.3 (`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N`)
- Status: open
- Category: Business logic
- CWE: CWE-362
- Affected: `POST /v2/transfers`

#### Description

The daily transfer limit is checked before the transfer is written, without a lock or atomic update. Parallel requests all pass the check.

#### Impact

A customer, or an attacker holding a customer session, can move more than the daily limit, which defeats a fraud control the bank relies on.

#### Steps to reproduce

1. Set a test account's remaining daily limit to 1,000.
2. Send five 900 transfers at the same time from the test account.
3. Four transfers succeed and the limit is exceeded.

#### Remediation

Make the limit check and the debit one atomic operation (a conditional update or a row lock on the limit record), and require an idempotency key on transfer requests.

<a id="nw-04"></a>

### NW-04: Missing rate limiting on OTP verification

- Severity: Medium
- CVSS: 6.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`)
- Status: open
- Category: API4:2023 Unrestricted Resource Consumption
- CWE: CWE-307
- Affected: `POST /v2/auth/otp/verify`

#### Description

The OTP verification endpoint accepts unlimited attempts for the same challenge.

#### Impact

A six digit OTP can be guessed within its validity window, which weakens the second factor.

#### Remediation

Allow at most five attempts per challenge, then invalidate it. Add per account and per IP throttling and alert on repeated failures.

<a id="nw-05"></a>

### NW-05: Verbose error messages expose stack traces

- Severity: Low
- Status: open
- Category: A05:2021 Security Misconfiguration
- CWE: CWE-209
- Affected: `https://portal.northwind.example/*`

#### Description

Unhandled exceptions return a full stack trace including framework versions and file paths.

#### Remediation

Return a generic error page with a correlation ID and log details server side only.

<a id="nw-06"></a>

### NW-06: Session cookie missing SameSite attribute

- Severity: Low
- Status: fixed
- Category: A01:2021 Broken Access Control
- CWE: CWE-1275
- Affected: `portal session cookie`

#### Description

The session cookie was set without SameSite. Fixed during the engagement and verified on retest.

#### Remediation

Set SameSite=Lax (or Strict) together with Secure and HttpOnly.

## Remediation plan

| Priority | Finding | Target |
| --- | --- | --- |
| Critical | NW-03: JWT signature not verified by the reporting service | 7 days from report date |
| High | NW-01: Broken object level authorization on account statements | 30 days from report date |
| High | NW-02: Transfer limit bypass through concurrent requests | 30 days from report date |
| Medium | NW-04: Missing rate limiting on OTP verification | 90 days from report date |
| Low | NW-05: Verbose error messages expose stack traces | 180 days from report date |

Retest each fix and update the finding status. Risk-accepted items need a named owner and an expiry date.
