# Threat model: Northwind payments API

Customers use the mobile app and web portal to view balances and send transfers. The API runs on Kubernetes, stores accounts in PostgreSQL, publishes transfer events to Kafka, and receives settlement webhooks from the payment processor. Support staff use an internal admin console.

## Data flow diagram

Dashed arrows cross a trust boundary.

```mermaid
flowchart LR
  subgraph n_Internet["Internet"]
    n_Customer["Customer"]
    n_Mobile_app["Mobile app"]
    n_Payment_processor["Payment processor"]
  end
  subgraph n_Cluster["Cluster"]
    n_Payments_API(["Payments API"])
    n_Admin_console(["Admin console"])
    n_Accounts_DB[("Accounts DB")]
    n_Transfer_events[("Transfer events")]
  end
  n_Customer -->|"credentials, transfer instructions"| n_Mobile_app
  n_Mobile_app -.->|"access token, transfer requests (HTTPS)"| n_Payments_API
  n_Payments_API -->|"balances, customer profile (TLS)"| n_Accounts_DB
  n_Payments_API -->|"transfer events (TCP)"| n_Transfer_events
  n_Payment_processor -.->|"settlement webhooks (HTTPS)"| n_Payments_API
  n_Admin_console -->|"customer lookups (TLS)"| n_Accounts_DB
```

## Elements

| Element | Type | Tags |
| --- | --- | --- |
| Customer | external entity | client |
| Mobile app | external entity | client, mobile |
| Payments API | process | internet-facing, api, auth, payment, multi-tenant |
| Admin console | process | admin, auth |
| Accounts DB | data store | database, pii |
| Transfer events | data store | queue |
| Payment processor | external entity | payment, webhook |

## Summary

46 threats: 2 critical, 13 high, 31 medium, 0 low.

| STRIDE | Count |
| --- | --- |
| Spoofing | 8 |
| Tampering | 10 |
| Repudiation | 7 |
| Information disclosure | 10 |
| Denial of service | 7 |
| Elevation of privilege | 4 |

## Threats

| ID | Severity | STRIDE | Element | Threat |
| --- | --- | --- | --- | --- |
| [T001](#t001) | Critical | Tampering | Payments API | Business logic abuse in payment flows of Payments API |
| [T002](#t002) | Critical | Elevation of privilege | Payments API | Cross-tenant data access in Payments API |
| [T003](#t003) | High | Spoofing | Admin console | Credential stuffing and weak login on Admin console |
| [T004](#t004) | High | Spoofing | Admin console | Session or token weaknesses in Admin console |
| [T005](#t005) | High | Spoofing | Payment processor | Forged webhook calls to Payment processor |
| [T006](#t006) | High | Spoofing | Payments API | Credential stuffing and weak login on Payments API |
| [T007](#t007) | High | Spoofing | Payments API | Session or token weaknesses in Payments API |
| [T008](#t008) | High | Tampering | Payments API | Client side controls trusted by Payments API |
| [T009](#t009) | High | Tampering | Payments API to Transfer events | Tampering with data in transit on Payments API to Transfer events |
| [T010](#t010) | High | Information disclosure | Accounts DB | Personal data over-collection or over-exposure in Accounts DB |
| [T011](#t011) | High | Information disclosure | Mobile app | Sensitive data stored insecurely on Mobile app |
| [T012](#t012) | High | Information disclosure | Payments API | Secrets exposed from Payments API |
| [T013](#t013) | High | Information disclosure | Payments API to Transfer events | Eavesdropping on Payments API to Transfer events |
| [T014](#t014) | High | Elevation of privilege | Admin console | Admin functions reachable by normal users in Admin console |
| [T015](#t015) | High | Elevation of privilege | Payments API | Missing authorisation checks in Payments API |
| [T016](#t016) | Medium | Spoofing | Customer | Impersonation of Customer |
| [T017](#t017) | Medium | Spoofing | Mobile app | Impersonation of Mobile app |
| [T018](#t018) | Medium | Spoofing | Payment processor | Impersonation of Payment processor |
| [T019](#t019) | Medium | Tampering | Accounts DB | Unauthorised modification of Accounts DB |
| [T020](#t020) | Medium | Tampering | Admin console | Input to Admin console alters its behaviour |
| [T021](#t021) | Medium | Tampering | Mobile app to Payments API | Tampering with data in transit on Mobile app to Payments API |
| [T022](#t022) | Medium | Tampering | Payment processor to Payments API | Tampering with data in transit on Payment processor to Payments API |
| [T023](#t023) | Medium | Tampering | Payments API | Input to Payments API alters its behaviour |
| [T024](#t024) | Medium | Tampering | Transfer events | Unauthorised modification of Transfer events |
| [T025](#t025) | Medium | Tampering | Transfer events | Message tampering or replay on Transfer events |
| [T026](#t026) | Medium | Repudiation | Accounts DB | Changes to Accounts DB not traceable |
| [T027](#t027) | Medium | Repudiation | Admin console | Actions by Admin console cannot be attributed |
| [T028](#t028) | Medium | Repudiation | Customer | Actions by Customer cannot be attributed |
| [T029](#t029) | Medium | Repudiation | Mobile app | Actions by Mobile app cannot be attributed |
| [T030](#t030) | Medium | Repudiation | Payment processor | Actions by Payment processor cannot be attributed |
| [T031](#t031) | Medium | Repudiation | Payments API | Actions by Payments API cannot be attributed |
| [T032](#t032) | Medium | Repudiation | Transfer events | Changes to Transfer events not traceable |
| [T033](#t033) | Medium | Information disclosure | Accounts DB | Exposure of data at rest in Accounts DB |
| [T034](#t034) | Medium | Information disclosure | Admin console | Admin console leaks internal detail in errors |
| [T035](#t035) | Medium | Information disclosure | Mobile app to Payments API | Eavesdropping on Mobile app to Payments API |
| [T036](#t036) | Medium | Information disclosure | Payment processor to Payments API | Eavesdropping on Payment processor to Payments API |
| [T037](#t037) | Medium | Information disclosure | Payments API | Payments API leaks internal detail in errors |
| [T038](#t038) | Medium | Information disclosure | Transfer events | Exposure of data at rest in Transfer events |
| [T039](#t039) | Medium | Denial of service | Accounts DB | Accounts DB unavailable or lost |
| [T040](#t040) | Medium | Denial of service | Admin console | Admin console can be exhausted by request volume or size |
| [T041](#t041) | Medium | Denial of service | Mobile app to Payments API | Mobile app to Payments API interrupted or flooded |
| [T042](#t042) | Medium | Denial of service | Payment processor to Payments API | Payment processor to Payments API interrupted or flooded |
| [T043](#t043) | Medium | Denial of service | Payments API | Payments API can be exhausted by request volume or size |
| [T044](#t044) | Medium | Denial of service | Payments API to Transfer events | Payments API to Transfer events interrupted or flooded |
| [T045](#t045) | Medium | Denial of service | Transfer events | Transfer events unavailable or lost |
| [T046](#t046) | Medium | Elevation of privilege | Admin console | Missing authorisation checks in Admin console |

<a id="t001"></a>

### T001: Business logic abuse in payment flows of Payments API

Tampering on Payments API (process). Severity: Critical.

Amounts, currency, or state transitions are trusted from the client, or the same request is processed twice.

Mitigations:

- Server side price and amount calculation
- Idempotency keys on money movement
- Explicit state machine for order or transfer status
- Limits and velocity checks

Test cases:

- [ ] Replay the same transfer request with the same idempotency key; confirm one transfer.
- [ ] Submit a negative and a zero amount; expect rejection.
- [ ] Submit two concurrent transfers that together exceed the balance; confirm only one succeeds.

<a id="t002"></a>

### T002: Cross-tenant data access in Payments API

Elevation of privilege on Payments API (process). Severity: Critical.

Tenant ID is taken from client input or not applied to every query, so one tenant reads another's data.

Mitigations:

- Derive tenant from the authenticated identity
- Tenant filter enforced in the data layer
- Row level security where the database supports it

Test cases:

- [ ] With users in two tenants, call list and detail endpoints across tenants; expect no cross-tenant data.

<a id="t003"></a>

### T003: Credential stuffing and weak login on Admin console

Spoofing on Admin console (process). Severity: High.

Login accepts reused or guessed passwords at scale.

Mitigations:

- MFA
- Breached password check
- Login throttling per account and per IP
- Uniform login errors

Test cases:

- [ ] Attempt 20 failed logins for one test account and confirm throttling or step-up.
- [ ] Confirm the error message is identical for unknown user and wrong password.

<a id="t004"></a>

### T004: Session or token weaknesses in Admin console

Spoofing on Admin console (process). Severity: High.

Tokens are long lived, not bound to audience, accepted with alg none, or not revoked on logout.

Mitigations:

- Short access token lifetime with refresh rotation
- Validate alg, iss, aud, exp
- Server side revocation on logout and password change

Test cases:

- [ ] Log out, then reuse the old token; expect 401.
- [ ] Send a token with alg none; expect 401.

<a id="t005"></a>

### T005: Forged webhook calls to Payment processor

Spoofing on Payment processor (external entity). Severity: High.

Webhook endpoints accept unsigned callbacks, so anyone can post fake events.

Mitigations:

- Verify provider signatures with a constant time compare
- Reject old timestamps
- Idempotent event handling

Test cases:

- [ ] Post a webhook with an invalid signature; expect 401 and no state change.
- [ ] Replay a valid event older than the tolerance window; expect rejection.

<a id="t006"></a>

### T006: Credential stuffing and weak login on Payments API

Spoofing on Payments API (process). Severity: High.

Login accepts reused or guessed passwords at scale.

Mitigations:

- MFA
- Breached password check
- Login throttling per account and per IP
- Uniform login errors

Test cases:

- [ ] Attempt 20 failed logins for one test account and confirm throttling or step-up.
- [ ] Confirm the error message is identical for unknown user and wrong password.

<a id="t007"></a>

### T007: Session or token weaknesses in Payments API

Spoofing on Payments API (process). Severity: High.

Tokens are long lived, not bound to audience, accepted with alg none, or not revoked on logout.

Mitigations:

- Short access token lifetime with refresh rotation
- Validate alg, iss, aud, exp
- Server side revocation on logout and password change

Test cases:

- [ ] Log out, then reuse the old token; expect 401.
- [ ] Send a token with alg none; expect 401.

<a id="t008"></a>

### T008: Client side controls trusted by Payments API

Tampering on Payments API (process). Severity: High.

Prices, roles, feature flags, or validation live only in the client and the server accepts whatever it sends.

Mitigations:

- Re-validate everything on the server
- Never accept role or price fields from the client

Test cases:

- [ ] Using an API client, send requests the UI would never produce (extra role field, altered price); confirm the server ignores or rejects them.

<a id="t009"></a>

### T009: Tampering with data in transit on Payments API to Transfer events

Tampering on Payments API to Transfer events (data flow). Severity: High.

Traffic on Payments API to Transfer events is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for Payments API to Transfer events fails when presented with an untrusted certificate.

<a id="t010"></a>

### T010: Personal data over-collection or over-exposure in Accounts DB

Information disclosure on Accounts DB (data store). Severity: High.

Responses or exports return more personal data than the caller needs; logs capture PII.

Mitigations:

- Response allowlists (DTOs)
- Field level masking
- Log redaction
- Retention limits

Test cases:

- [ ] Compare API responses with the UI fields actually shown; remove anything unused.
- [ ] Search logs for email addresses and national ID patterns.

<a id="t011"></a>

### T011: Sensitive data stored insecurely on Mobile app

Information disclosure on Mobile app (external entity). Severity: High.

Tokens or personal data are kept in plain local storage, logs, or backups on the device.

Mitigations:

- Keychain or Keystore for secrets
- Exclude sensitive files from backups
- No secrets in app bundle

Test cases:

- [ ] Inspect the app sandbox on a test device after login; confirm no tokens in plain files or preferences.

<a id="t012"></a>

### T012: Secrets exposed from Payments API

Information disclosure on Payments API (process). Severity: High.

Credentials are in code, images, environment dumps, or CI logs.

Mitigations:

- Secrets manager with short lived credentials
- Secret scanning in CI and pre-commit

Test cases:

- [ ] Run a secret scanner over the repository history and the built image for Payments API.

<a id="t013"></a>

### T013: Eavesdropping on Payments API to Transfer events

Information disclosure on Payments API to Transfer events (data flow). Severity: High.

Sensitive data on Payments API to Transfer events is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for Payments API to Transfer events; confirm no tokens, passwords, or personal data in URLs.

<a id="t014"></a>

### T014: Admin functions reachable by normal users in Admin console

Elevation of privilege on Admin console (process). Severity: High.

Admin routes rely on hidden UI rather than server side role checks.

Mitigations:

- Separate admin app or route prefix with enforced role checks
- MFA and IP allowlist for admin access

Test cases:

- [ ] Call each admin endpoint with a non-admin session; expect 403.

<a id="t015"></a>

### T015: Missing authorisation checks in Payments API

Elevation of privilege on Payments API (process). Severity: High.

Object level or function level authorisation is missing, so a user acts on data or functions they do not own.

Mitigations:

- Deny by default authorisation enforced server side on every request
- Ownership check on every object lookup
- Central policy, not per-handler ad hoc checks

Test cases:

- [ ] With two test users, request user B's objects using user A's session; expect 403 or 404.
- [ ] Call every admin route with a normal user session; expect 403.

<a id="t016"></a>

### T016: Impersonation of Customer

Spoofing on Customer (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as Customer.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints Customer uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t017"></a>

### T017: Impersonation of Mobile app

Spoofing on Mobile app (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as Mobile app.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints Mobile app uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t018"></a>

### T018: Impersonation of Payment processor

Spoofing on Payment processor (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as Payment processor.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints Payment processor uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t019"></a>

### T019: Unauthorised modification of Accounts DB

Tampering on Accounts DB (data store). Severity: Medium.

Records in Accounts DB are changed outside approved code paths, by over-privileged service accounts or operators.

Mitigations:

- Least privilege database roles per service
- Change auditing on sensitive tables
- Integrity checks on critical records

Test cases:

- [ ] List the grants for each service account on Accounts DB; confirm no DDL or broad write rights.

<a id="t020"></a>

### T020: Input to Admin console alters its behaviour

Tampering on Admin console (process). Severity: Medium.

Untrusted input reaches an interpreter (SQL, shell, template, deserializer) inside Admin console.

Mitigations:

- Parameterised queries and safe APIs
- Schema validation at the boundary
- No native deserialisation of untrusted data

Test cases:

- [ ] Run SAST rules for injection sinks on Admin console and resolve every hit.
- [ ] Add unit tests that send quote, angle bracket, and null byte input to each parser and assert it is rejected or treated as data.

<a id="t021"></a>

### T021: Tampering with data in transit on Mobile app to Payments API

Tampering on Mobile app to Payments API (data flow). Severity: Medium.

Traffic on Mobile app to Payments API is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for Mobile app to Payments API fails when presented with an untrusted certificate.

<a id="t022"></a>

### T022: Tampering with data in transit on Payment processor to Payments API

Tampering on Payment processor to Payments API (data flow). Severity: Medium.

Traffic on Payment processor to Payments API is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for Payment processor to Payments API fails when presented with an untrusted certificate.

<a id="t023"></a>

### T023: Input to Payments API alters its behaviour

Tampering on Payments API (process). Severity: Medium.

Untrusted input reaches an interpreter (SQL, shell, template, deserializer) inside Payments API.

Mitigations:

- Parameterised queries and safe APIs
- Schema validation at the boundary
- No native deserialisation of untrusted data

Test cases:

- [ ] Run SAST rules for injection sinks on Payments API and resolve every hit.
- [ ] Add unit tests that send quote, angle bracket, and null byte input to each parser and assert it is rejected or treated as data.

<a id="t024"></a>

### T024: Unauthorised modification of Transfer events

Tampering on Transfer events (data store). Severity: Medium.

Records in Transfer events are changed outside approved code paths, by over-privileged service accounts or operators.

Mitigations:

- Least privilege database roles per service
- Change auditing on sensitive tables
- Integrity checks on critical records

Test cases:

- [ ] List the grants for each service account on Transfer events; confirm no DDL or broad write rights.

<a id="t025"></a>

### T025: Message tampering or replay on Transfer events

Tampering on Transfer events (data store). Severity: Medium.

Consumers trust any message on the queue; there is no producer authentication or de-duplication.

Mitigations:

- Per-producer credentials and topic ACLs
- Message signing for high value events
- Idempotent consumers

Test cases:

- [ ] Publish a duplicate message in a test environment; confirm it is processed once.

<a id="t026"></a>

### T026: Changes to Accounts DB not traceable

Repudiation on Accounts DB (data store). Severity: Medium.

There is no record of who changed or deleted data.

Mitigations:

- Row level audit columns or change data capture for sensitive entities

Test cases:

- [ ] Update a sensitive record and confirm the change is traceable to an actor.

<a id="t027"></a>

### T027: Actions by Admin console cannot be attributed

Repudiation on Admin console (process). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t028"></a>

### T028: Actions by Customer cannot be attributed

Repudiation on Customer (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t029"></a>

### T029: Actions by Mobile app cannot be attributed

Repudiation on Mobile app (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t030"></a>

### T030: Actions by Payment processor cannot be attributed

Repudiation on Payment processor (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t031"></a>

### T031: Actions by Payments API cannot be attributed

Repudiation on Payments API (process). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t032"></a>

### T032: Changes to Transfer events not traceable

Repudiation on Transfer events (data store). Severity: Medium.

There is no record of who changed or deleted data.

Mitigations:

- Row level audit columns or change data capture for sensitive entities

Test cases:

- [ ] Update a sensitive record and confirm the change is traceable to an actor.

<a id="t033"></a>

### T033: Exposure of data at rest in Accounts DB

Information disclosure on Accounts DB (data store). Severity: Medium.

Backups, snapshots, or the store itself are readable by people or systems that should not see the data.

Mitigations:

- Encryption at rest with managed keys
- Private network access only
- Restricted backup access

Test cases:

- [ ] Confirm Accounts DB has no public endpoint and that encryption at rest is enabled in the config.
- [ ] Confirm backup and snapshot sharing is limited to the owning account.

<a id="t034"></a>

### T034: Admin console leaks internal detail in errors

Information disclosure on Admin console (process). Severity: Medium.

Stack traces, SQL errors, or internal hostnames are returned to callers.

Mitigations:

- Generic error responses with a correlation ID
- Detailed errors only in server logs

Test cases:

- [ ] Trigger a validation error and a server error; confirm the response has no stack trace or internal names.

<a id="t035"></a>

### T035: Eavesdropping on Mobile app to Payments API

Information disclosure on Mobile app to Payments API (data flow). Severity: Medium.

Sensitive data on Mobile app to Payments API is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for Mobile app to Payments API; confirm no tokens, passwords, or personal data in URLs.

<a id="t036"></a>

### T036: Eavesdropping on Payment processor to Payments API

Information disclosure on Payment processor to Payments API (data flow). Severity: Medium.

Sensitive data on Payment processor to Payments API is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for Payment processor to Payments API; confirm no tokens, passwords, or personal data in URLs.

<a id="t037"></a>

### T037: Payments API leaks internal detail in errors

Information disclosure on Payments API (process). Severity: Medium.

Stack traces, SQL errors, or internal hostnames are returned to callers.

Mitigations:

- Generic error responses with a correlation ID
- Detailed errors only in server logs

Test cases:

- [ ] Trigger a validation error and a server error; confirm the response has no stack trace or internal names.

<a id="t038"></a>

### T038: Exposure of data at rest in Transfer events

Information disclosure on Transfer events (data store). Severity: Medium.

Backups, snapshots, or the store itself are readable by people or systems that should not see the data.

Mitigations:

- Encryption at rest with managed keys
- Private network access only
- Restricted backup access

Test cases:

- [ ] Confirm Transfer events has no public endpoint and that encryption at rest is enabled in the config.
- [ ] Confirm backup and snapshot sharing is limited to the owning account.

<a id="t039"></a>

### T039: Accounts DB unavailable or lost

Denial of service on Accounts DB (data store). Severity: Medium.

Storage fills, connections are exhausted, or data is deleted without a tested restore.

Mitigations:

- Connection pooling and quotas
- Backups with a tested restore
- Deletion protection

Test cases:

- [ ] Restore the latest backup of Accounts DB into a test environment and time it against the RTO.

<a id="t040"></a>

### T040: Admin console can be exhausted by request volume or size

Denial of service on Admin console (process). Severity: Medium.

Unbounded request rates, payload sizes, or expensive queries let one caller degrade service.

Mitigations:

- Rate limits per identity and per IP
- Request size and pagination limits
- Timeouts on downstream calls

Test cases:

- [ ] In a test environment, exceed the documented rate limit and confirm 429 responses.
- [ ] Send a body above the size limit and confirm a 413 without high CPU or memory use.

<a id="t041"></a>

### T041: Mobile app to Payments API interrupted or flooded

Denial of service on Mobile app to Payments API (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for Mobile app to Payments API slow in a test environment and confirm the caller times out cleanly.

<a id="t042"></a>

### T042: Payment processor to Payments API interrupted or flooded

Denial of service on Payment processor to Payments API (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for Payment processor to Payments API slow in a test environment and confirm the caller times out cleanly.

<a id="t043"></a>

### T043: Payments API can be exhausted by request volume or size

Denial of service on Payments API (process). Severity: Medium.

Unbounded request rates, payload sizes, or expensive queries let one caller degrade service.

Mitigations:

- Rate limits per identity and per IP
- Request size and pagination limits
- Timeouts on downstream calls

Test cases:

- [ ] In a test environment, exceed the documented rate limit and confirm 429 responses.
- [ ] Send a body above the size limit and confirm a 413 without high CPU or memory use.

<a id="t044"></a>

### T044: Payments API to Transfer events interrupted or flooded

Denial of service on Payments API to Transfer events (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for Payments API to Transfer events slow in a test environment and confirm the caller times out cleanly.

<a id="t045"></a>

### T045: Transfer events unavailable or lost

Denial of service on Transfer events (data store). Severity: Medium.

Storage fills, connections are exhausted, or data is deleted without a tested restore.

Mitigations:

- Connection pooling and quotas
- Backups with a tested restore
- Deletion protection

Test cases:

- [ ] Restore the latest backup of Transfer events into a test environment and time it against the RTO.

<a id="t046"></a>

### T046: Missing authorisation checks in Admin console

Elevation of privilege on Admin console (process). Severity: Medium.

Object level or function level authorisation is missing, so a user acts on data or functions they do not own.

Mitigations:

- Deny by default authorisation enforced server side on every request
- Ownership check on every object lookup
- Central policy, not per-handler ad hoc checks

Test cases:

- [ ] With two test users, request user B's objects using user A's session; expect 403 or 404.
- [ ] Call every admin route with a normal user session; expect 403.
