# Threat model: Support chatbot

A React single page app lets customers chat with an AI assistant built on OpenAI. The Node API
retrieves the customer's past tickets from PostgreSQL and passes them to the LLM as context.
Customers can upload screenshots, which go to an S3 bucket. Each business customer is a tenant
and agents from one tenant must never see another tenant's tickets. Support admins use a
dashboard to review conversations.

> Components and flows were inferred from a text description. Check them against the real architecture before relying on this model.

## Data flow diagram

Dashed arrows cross a trust boundary.

```mermaid
flowchart LR
  n_User["User"]
  n_Web_frontend["Web frontend"]
  n_Admin_console(["Admin console"])
  n_API_service(["API service"])
  n_Primary_database[("Primary database")]
  n_Object_storage[("Object storage")]
  n_LLM_provider["LLM provider"]
  n_User -.->|"user input"| n_Web_frontend
  n_Web_frontend -.->|"requests (HTTPS)"| n_API_service
  n_User -.->|"admin actions (HTTPS)"| n_Admin_console
  n_Admin_console -->|"admin requests (HTTPS)"| n_API_service
  n_API_service -->|"reads and writes"| n_Primary_database
  n_API_service -->|"reads and writes"| n_Object_storage
  n_API_service -.->|"API calls (HTTPS)"| n_LLM_provider
```

## Elements

| Element | Type | Tags |
| --- | --- | --- |
| User | external entity | client |
| Web frontend | external entity | client, spa |
| Admin console | process | admin, auth |
| API service | process | api, internet-facing, auth, multi-tenant, upload, llm |
| Primary database | data store | database |
| Object storage | data store | object-storage, upload |
| LLM provider | external entity | llm, ai |

## Summary

50 threats: 1 critical, 14 high, 35 medium, 0 low.

| STRIDE | Count |
| --- | --- |
| Spoofing | 7 |
| Tampering | 11 |
| Repudiation | 7 |
| Information disclosure | 12 |
| Denial of service | 8 |
| Elevation of privilege | 5 |

## Threats

| ID | Severity | STRIDE | Element | Threat |
| --- | --- | --- | --- | --- |
| [T001](#t001) | Critical | Elevation of privilege | API service | Cross-tenant data access in API service |
| [T002](#t002) | High | Spoofing | API service | Credential stuffing and weak login on API service |
| [T003](#t003) | High | Spoofing | API service | Session or token weaknesses in API service |
| [T004](#t004) | High | Spoofing | Admin console | Credential stuffing and weak login on Admin console |
| [T005](#t005) | High | Spoofing | Admin console | Session or token weaknesses in Admin console |
| [T006](#t006) | High | Tampering | API service | Malicious file upload to API service |
| [T007](#t007) | High | Tampering | API service | Client side controls trusted by API service |
| [T008](#t008) | High | Tampering | Object storage | Malicious file upload to Object storage |
| [T009](#t009) | High | Information disclosure | API service | Prompt injection and data leakage via API service |
| [T010](#t010) | High | Information disclosure | API service | Secrets exposed from API service |
| [T011](#t011) | High | Information disclosure | LLM provider | Prompt injection and data leakage via LLM provider |
| [T012](#t012) | High | Information disclosure | Object storage | Public exposure of Object storage |
| [T013](#t013) | High | Elevation of privilege | API service | Missing authorisation checks in API service |
| [T014](#t014) | High | Elevation of privilege | API service | Excessive agency of the model integration in API service |
| [T015](#t015) | High | Elevation of privilege | Admin console | Admin functions reachable by normal users in Admin console |
| [T016](#t016) | Medium | Spoofing | LLM provider | Impersonation of LLM provider |
| [T017](#t017) | Medium | Spoofing | User | Impersonation of User |
| [T018](#t018) | Medium | Spoofing | Web frontend | Impersonation of Web frontend |
| [T019](#t019) | Medium | Tampering | API service | Input to API service alters its behaviour |
| [T020](#t020) | Medium | Tampering | API service to LLM provider | Tampering with data in transit on API service to LLM provider |
| [T021](#t021) | Medium | Tampering | Admin console | Input to Admin console alters its behaviour |
| [T022](#t022) | Medium | Tampering | Object storage | Unauthorised modification of Object storage |
| [T023](#t023) | Medium | Tampering | Primary database | Unauthorised modification of Primary database |
| [T024](#t024) | Medium | Tampering | User to Admin console | Tampering with data in transit on User to Admin console |
| [T025](#t025) | Medium | Tampering | User to Web frontend | Tampering with data in transit on User to Web frontend |
| [T026](#t026) | Medium | Tampering | Web frontend to API service | Tampering with data in transit on Web frontend to API service |
| [T027](#t027) | Medium | Repudiation | API service | Actions by API service cannot be attributed |
| [T028](#t028) | Medium | Repudiation | Admin console | Actions by Admin console cannot be attributed |
| [T029](#t029) | Medium | Repudiation | LLM provider | Actions by LLM provider cannot be attributed |
| [T030](#t030) | Medium | Repudiation | Object storage | Changes to Object storage not traceable |
| [T031](#t031) | Medium | Repudiation | Primary database | Changes to Primary database not traceable |
| [T032](#t032) | Medium | Repudiation | User | Actions by User cannot be attributed |
| [T033](#t033) | Medium | Repudiation | Web frontend | Actions by Web frontend cannot be attributed |
| [T034](#t034) | Medium | Information disclosure | API service | API service leaks internal detail in errors |
| [T035](#t035) | Medium | Information disclosure | API service to LLM provider | Eavesdropping on API service to LLM provider |
| [T036](#t036) | Medium | Information disclosure | Admin console | Admin console leaks internal detail in errors |
| [T037](#t037) | Medium | Information disclosure | Object storage | Exposure of data at rest in Object storage |
| [T038](#t038) | Medium | Information disclosure | Primary database | Exposure of data at rest in Primary database |
| [T039](#t039) | Medium | Information disclosure | User to Admin console | Eavesdropping on User to Admin console |
| [T040](#t040) | Medium | Information disclosure | User to Web frontend | Eavesdropping on User to Web frontend |
| [T041](#t041) | Medium | Information disclosure | Web frontend to API service | Eavesdropping on Web frontend to API service |
| [T042](#t042) | Medium | Denial of service | API service | API service can be exhausted by request volume or size |
| [T043](#t043) | Medium | Denial of service | API service to LLM provider | API service to LLM provider interrupted or flooded |
| [T044](#t044) | Medium | Denial of service | Admin console | Admin console can be exhausted by request volume or size |
| [T045](#t045) | Medium | Denial of service | Object storage | Object storage unavailable or lost |
| [T046](#t046) | Medium | Denial of service | Primary database | Primary database unavailable or lost |
| [T047](#t047) | Medium | Denial of service | User to Admin console | User to Admin console interrupted or flooded |
| [T048](#t048) | Medium | Denial of service | User to Web frontend | User to Web frontend interrupted or flooded |
| [T049](#t049) | Medium | Denial of service | Web frontend to API service | Web frontend to API service interrupted or flooded |
| [T050](#t050) | Medium | Elevation of privilege | Admin console | Missing authorisation checks in Admin console |

<a id="t001"></a>

### T001: Cross-tenant data access in API service

Elevation of privilege on API service (process). Severity: Critical.

Tenant ID is taken from client input or not applied to every query, so one tenant reads another's data.

Mitigations:

- Derive tenant from the authenticated identity
- Tenant filter enforced in the data layer
- Row level security where the database supports it

Test cases:

- [ ] With users in two tenants, call list and detail endpoints across tenants; expect no cross-tenant data.

<a id="t002"></a>

### T002: Credential stuffing and weak login on API service

Spoofing on API service (process). Severity: High.

Login accepts reused or guessed passwords at scale.

Mitigations:

- MFA
- Breached password check
- Login throttling per account and per IP
- Uniform login errors

Test cases:

- [ ] Attempt 20 failed logins for one test account and confirm throttling or step-up.
- [ ] Confirm the error message is identical for unknown user and wrong password.

<a id="t003"></a>

### T003: Session or token weaknesses in API service

Spoofing on API service (process). Severity: High.

Tokens are long lived, not bound to audience, accepted with alg none, or not revoked on logout.

Mitigations:

- Short access token lifetime with refresh rotation
- Validate alg, iss, aud, exp
- Server side revocation on logout and password change

Test cases:

- [ ] Log out, then reuse the old token; expect 401.
- [ ] Send a token with alg none; expect 401.

<a id="t004"></a>

### T004: Credential stuffing and weak login on Admin console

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

<a id="t005"></a>

### T005: Session or token weaknesses in Admin console

Spoofing on Admin console (process). Severity: High.

Tokens are long lived, not bound to audience, accepted with alg none, or not revoked on logout.

Mitigations:

- Short access token lifetime with refresh rotation
- Validate alg, iss, aud, exp
- Server side revocation on logout and password change

Test cases:

- [ ] Log out, then reuse the old token; expect 401.
- [ ] Send a token with alg none; expect 401.

<a id="t006"></a>

### T006: Malicious file upload to API service

Tampering on API service (process). Severity: High.

Uploaded files are stored with user controlled names or types, served from the app origin, or parsed unsafely.

Mitigations:

- Allowlist types by content, not extension
- Random storage names
- Serve from a separate domain
- Size limits and malware scanning

Test cases:

- [ ] Upload a file whose extension and content type disagree; expect rejection.
- [ ] Confirm uploaded files are served with Content-Disposition attachment from a separate origin.

<a id="t007"></a>

### T007: Client side controls trusted by API service

Tampering on API service (process). Severity: High.

Prices, roles, feature flags, or validation live only in the client and the server accepts whatever it sends.

Mitigations:

- Re-validate everything on the server
- Never accept role or price fields from the client

Test cases:

- [ ] Using an API client, send requests the UI would never produce (extra role field, altered price); confirm the server ignores or rejects them.

<a id="t008"></a>

### T008: Malicious file upload to Object storage

Tampering on Object storage (data store). Severity: High.

Uploaded files are stored with user controlled names or types, served from the app origin, or parsed unsafely.

Mitigations:

- Allowlist types by content, not extension
- Random storage names
- Serve from a separate domain
- Size limits and malware scanning

Test cases:

- [ ] Upload a file whose extension and content type disagree; expect rejection.
- [ ] Confirm uploaded files are served with Content-Disposition attachment from a separate origin.

<a id="t009"></a>

### T009: Prompt injection and data leakage via API service

Information disclosure on API service (process). Severity: High.

Untrusted text reaches the model, which then reveals system prompts or other users' data, or triggers tools.

Mitigations:

- Treat model output as untrusted
- No secrets in prompts
- Per-user retrieval scoping
- Human approval for side effecting tool calls

Test cases:

- [ ] Feed documents containing instructions to the retrieval pipeline in a test tenant; confirm the assistant does not follow them or reveal other tenants' content.

<a id="t010"></a>

### T010: Secrets exposed from API service

Information disclosure on API service (process). Severity: High.

Credentials are in code, images, environment dumps, or CI logs.

Mitigations:

- Secrets manager with short lived credentials
- Secret scanning in CI and pre-commit

Test cases:

- [ ] Run a secret scanner over the repository history and the built image for API service.

<a id="t011"></a>

### T011: Prompt injection and data leakage via LLM provider

Information disclosure on LLM provider (external entity). Severity: High.

Untrusted text reaches the model, which then reveals system prompts or other users' data, or triggers tools.

Mitigations:

- Treat model output as untrusted
- No secrets in prompts
- Per-user retrieval scoping
- Human approval for side effecting tool calls

Test cases:

- [ ] Feed documents containing instructions to the retrieval pipeline in a test tenant; confirm the assistant does not follow them or reveal other tenants' content.

<a id="t012"></a>

### T012: Public exposure of Object storage

Information disclosure on Object storage (data store). Severity: High.

Bucket or container policies allow public listing or reads.

Mitigations:

- Block public access at the account level
- Pre-signed URLs with short expiry for downloads

Test cases:

- [ ] Review the bucket policy and public access block settings in your IaC for Object storage.

<a id="t013"></a>

### T013: Missing authorisation checks in API service

Elevation of privilege on API service (process). Severity: High.

Object level or function level authorisation is missing, so a user acts on data or functions they do not own.

Mitigations:

- Deny by default authorisation enforced server side on every request
- Ownership check on every object lookup
- Central policy, not per-handler ad hoc checks

Test cases:

- [ ] With two test users, request user B's objects using user A's session; expect 403 or 404.
- [ ] Call every admin route with a normal user session; expect 403.

<a id="t014"></a>

### T014: Excessive agency of the model integration in API service

Elevation of privilege on API service (process). Severity: High.

The model can call tools with broad permissions, so a manipulated response causes real changes.

Mitigations:

- Least privilege tool scopes
- Allowlisted actions
- Confirmation for writes

Test cases:

- [ ] List every tool the model can call and confirm each has the narrowest scope and a write confirmation.

<a id="t015"></a>

### T015: Admin functions reachable by normal users in Admin console

Elevation of privilege on Admin console (process). Severity: High.

Admin routes rely on hidden UI rather than server side role checks.

Mitigations:

- Separate admin app or route prefix with enforced role checks
- MFA and IP allowlist for admin access

Test cases:

- [ ] Call each admin endpoint with a non-admin session; expect 403.

<a id="t016"></a>

### T016: Impersonation of LLM provider

Spoofing on LLM provider (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as LLM provider.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints LLM provider uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t017"></a>

### T017: Impersonation of User

Spoofing on User (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as User.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints User uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t018"></a>

### T018: Impersonation of Web frontend

Spoofing on Web frontend (external entity). Severity: Medium.

A caller presents stolen or forged credentials and is treated as Web frontend.

Mitigations:

- Strong authentication (MFA for humans, mTLS or signed tokens for services)
- Short-lived tokens with audience and issuer checks

Test cases:

- [ ] Send a request to the endpoints Web frontend uses with no credentials; expect 401.
- [ ] Replay an expired token and a token minted for another audience; expect 401.

<a id="t019"></a>

### T019: Input to API service alters its behaviour

Tampering on API service (process). Severity: Medium.

Untrusted input reaches an interpreter (SQL, shell, template, deserializer) inside API service.

Mitigations:

- Parameterised queries and safe APIs
- Schema validation at the boundary
- No native deserialisation of untrusted data

Test cases:

- [ ] Run SAST rules for injection sinks on API service and resolve every hit.
- [ ] Add unit tests that send quote, angle bracket, and null byte input to each parser and assert it is rejected or treated as data.

<a id="t020"></a>

### T020: Tampering with data in transit on API service to LLM provider

Tampering on API service to LLM provider (data flow). Severity: Medium.

Traffic on API service to LLM provider is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for API service to LLM provider fails when presented with an untrusted certificate.

<a id="t021"></a>

### T021: Input to Admin console alters its behaviour

Tampering on Admin console (process). Severity: Medium.

Untrusted input reaches an interpreter (SQL, shell, template, deserializer) inside Admin console.

Mitigations:

- Parameterised queries and safe APIs
- Schema validation at the boundary
- No native deserialisation of untrusted data

Test cases:

- [ ] Run SAST rules for injection sinks on Admin console and resolve every hit.
- [ ] Add unit tests that send quote, angle bracket, and null byte input to each parser and assert it is rejected or treated as data.

<a id="t022"></a>

### T022: Unauthorised modification of Object storage

Tampering on Object storage (data store). Severity: Medium.

Records in Object storage are changed outside approved code paths, by over-privileged service accounts or operators.

Mitigations:

- Least privilege database roles per service
- Change auditing on sensitive tables
- Integrity checks on critical records

Test cases:

- [ ] List the grants for each service account on Object storage; confirm no DDL or broad write rights.

<a id="t023"></a>

### T023: Unauthorised modification of Primary database

Tampering on Primary database (data store). Severity: Medium.

Records in Primary database are changed outside approved code paths, by over-privileged service accounts or operators.

Mitigations:

- Least privilege database roles per service
- Change auditing on sensitive tables
- Integrity checks on critical records

Test cases:

- [ ] List the grants for each service account on Primary database; confirm no DDL or broad write rights.

<a id="t024"></a>

### T024: Tampering with data in transit on User to Admin console

Tampering on User to Admin console (data flow). Severity: Medium.

Traffic on User to Admin console is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for User to Admin console fails when presented with an untrusted certificate.

<a id="t025"></a>

### T025: Tampering with data in transit on User to Web frontend

Tampering on User to Web frontend (data flow). Severity: Medium.

Traffic on User to Web frontend is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for User to Web frontend fails when presented with an untrusted certificate.

<a id="t026"></a>

### T026: Tampering with data in transit on Web frontend to API service

Tampering on Web frontend to API service (data flow). Severity: Medium.

Traffic on Web frontend to API service is modified because it is unencrypted or certificates are not validated.

Mitigations:

- TLS 1.2+ with certificate validation
- mTLS or message signing for service to service calls

Test cases:

- [ ] Confirm the client for Web frontend to API service fails when presented with an untrusted certificate.

<a id="t027"></a>

### T027: Actions by API service cannot be attributed

Repudiation on API service (process). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t028"></a>

### T028: Actions by Admin console cannot be attributed

Repudiation on Admin console (process). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t029"></a>

### T029: Actions by LLM provider cannot be attributed

Repudiation on LLM provider (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t030"></a>

### T030: Changes to Object storage not traceable

Repudiation on Object storage (data store). Severity: Medium.

There is no record of who changed or deleted data.

Mitigations:

- Row level audit columns or change data capture for sensitive entities

Test cases:

- [ ] Update a sensitive record and confirm the change is traceable to an actor.

<a id="t031"></a>

### T031: Changes to Primary database not traceable

Repudiation on Primary database (data store). Severity: Medium.

There is no record of who changed or deleted data.

Mitigations:

- Row level audit columns or change data capture for sensitive entities

Test cases:

- [ ] Update a sensitive record and confirm the change is traceable to an actor.

<a id="t032"></a>

### T032: Actions by User cannot be attributed

Repudiation on User (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t033"></a>

### T033: Actions by Web frontend cannot be attributed

Repudiation on Web frontend (external entity). Severity: Medium.

Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents cannot be reconstructed.

Mitigations:

- Structured audit log with actor, action, object, result, and request ID
- Ship logs to a store the application cannot modify

Test cases:

- [ ] Perform a privileged action and confirm one audit event with actor, target, and result.
- [ ] Confirm the application role has no delete permission on the audit store.

<a id="t034"></a>

### T034: API service leaks internal detail in errors

Information disclosure on API service (process). Severity: Medium.

Stack traces, SQL errors, or internal hostnames are returned to callers.

Mitigations:

- Generic error responses with a correlation ID
- Detailed errors only in server logs

Test cases:

- [ ] Trigger a validation error and a server error; confirm the response has no stack trace or internal names.

<a id="t035"></a>

### T035: Eavesdropping on API service to LLM provider

Information disclosure on API service to LLM provider (data flow). Severity: Medium.

Sensitive data on API service to LLM provider is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for API service to LLM provider; confirm no tokens, passwords, or personal data in URLs.

<a id="t036"></a>

### T036: Admin console leaks internal detail in errors

Information disclosure on Admin console (process). Severity: Medium.

Stack traces, SQL errors, or internal hostnames are returned to callers.

Mitigations:

- Generic error responses with a correlation ID
- Detailed errors only in server logs

Test cases:

- [ ] Trigger a validation error and a server error; confirm the response has no stack trace or internal names.

<a id="t037"></a>

### T037: Exposure of data at rest in Object storage

Information disclosure on Object storage (data store). Severity: Medium.

Backups, snapshots, or the store itself are readable by people or systems that should not see the data.

Mitigations:

- Encryption at rest with managed keys
- Private network access only
- Restricted backup access

Test cases:

- [ ] Confirm Object storage has no public endpoint and that encryption at rest is enabled in the config.
- [ ] Confirm backup and snapshot sharing is limited to the owning account.

<a id="t038"></a>

### T038: Exposure of data at rest in Primary database

Information disclosure on Primary database (data store). Severity: Medium.

Backups, snapshots, or the store itself are readable by people or systems that should not see the data.

Mitigations:

- Encryption at rest with managed keys
- Private network access only
- Restricted backup access

Test cases:

- [ ] Confirm Primary database has no public endpoint and that encryption at rest is enabled in the config.
- [ ] Confirm backup and snapshot sharing is limited to the owning account.

<a id="t039"></a>

### T039: Eavesdropping on User to Admin console

Information disclosure on User to Admin console (data flow). Severity: Medium.

Sensitive data on User to Admin console is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for User to Admin console; confirm no tokens, passwords, or personal data in URLs.

<a id="t040"></a>

### T040: Eavesdropping on User to Web frontend

Information disclosure on User to Web frontend (data flow). Severity: Medium.

Sensitive data on User to Web frontend is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for User to Web frontend; confirm no tokens, passwords, or personal data in URLs.

<a id="t041"></a>

### T041: Eavesdropping on Web frontend to API service

Information disclosure on Web frontend to API service (data flow). Severity: Medium.

Sensitive data on Web frontend to API service is visible to anyone on the network path, or ends up in proxy and access logs.

Mitigations:

- Encrypt in transit
- Keep secrets and tokens out of URLs and query strings

Test cases:

- [ ] Inspect access logs for Web frontend to API service; confirm no tokens, passwords, or personal data in URLs.

<a id="t042"></a>

### T042: API service can be exhausted by request volume or size

Denial of service on API service (process). Severity: Medium.

Unbounded request rates, payload sizes, or expensive queries let one caller degrade service.

Mitigations:

- Rate limits per identity and per IP
- Request size and pagination limits
- Timeouts on downstream calls

Test cases:

- [ ] In a test environment, exceed the documented rate limit and confirm 429 responses.
- [ ] Send a body above the size limit and confirm a 413 without high CPU or memory use.

<a id="t043"></a>

### T043: API service to LLM provider interrupted or flooded

Denial of service on API service to LLM provider (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for API service to LLM provider slow in a test environment and confirm the caller times out cleanly.

<a id="t044"></a>

### T044: Admin console can be exhausted by request volume or size

Denial of service on Admin console (process). Severity: Medium.

Unbounded request rates, payload sizes, or expensive queries let one caller degrade service.

Mitigations:

- Rate limits per identity and per IP
- Request size and pagination limits
- Timeouts on downstream calls

Test cases:

- [ ] In a test environment, exceed the documented rate limit and confirm 429 responses.
- [ ] Send a body above the size limit and confirm a 413 without high CPU or memory use.

<a id="t045"></a>

### T045: Object storage unavailable or lost

Denial of service on Object storage (data store). Severity: Medium.

Storage fills, connections are exhausted, or data is deleted without a tested restore.

Mitigations:

- Connection pooling and quotas
- Backups with a tested restore
- Deletion protection

Test cases:

- [ ] Restore the latest backup of Object storage into a test environment and time it against the RTO.

<a id="t046"></a>

### T046: Primary database unavailable or lost

Denial of service on Primary database (data store). Severity: Medium.

Storage fills, connections are exhausted, or data is deleted without a tested restore.

Mitigations:

- Connection pooling and quotas
- Backups with a tested restore
- Deletion protection

Test cases:

- [ ] Restore the latest backup of Primary database into a test environment and time it against the RTO.

<a id="t047"></a>

### T047: User to Admin console interrupted or flooded

Denial of service on User to Admin console (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for User to Admin console slow in a test environment and confirm the caller times out cleanly.

<a id="t048"></a>

### T048: User to Web frontend interrupted or flooded

Denial of service on User to Web frontend (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for User to Web frontend slow in a test environment and confirm the caller times out cleanly.

<a id="t049"></a>

### T049: Web frontend to API service interrupted or flooded

Denial of service on Web frontend to API service (data flow). Severity: Medium.

The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.

Mitigations:

- Timeouts, bounded retries with backoff, circuit breakers

Test cases:

- [ ] Make the downstream for Web frontend to API service slow in a test environment and confirm the caller times out cleanly.

<a id="t050"></a>

### T050: Missing authorisation checks in Admin console

Elevation of privilege on Admin console (process). Severity: Medium.

Object level or function level authorisation is missing, so a user acts on data or functions they do not own.

Mitigations:

- Deny by default authorisation enforced server side on every request
- Ownership check on every object lookup
- Central policy, not per-handler ad hoc checks

Test cases:

- [ ] With two test users, request user B's objects using user A's session; expect 403 or 404.
- [ ] Call every admin route with a normal user session; expect 403.
