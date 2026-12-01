"""STRIDE threat library.

Each entry applies to DFD element types (STRIDE per element, as in the
Microsoft SDL) and optionally to tags. Test cases are verification steps
you run against your own system in a test environment.
"""

from __future__ import annotations

from dataclasses import dataclass, field

STRIDE = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}

# STRIDE per element: which categories apply to which DFD element type.
PER_ELEMENT = {
    "external_entity": {"S", "R"},
    "process": set(STRIDE),
    "data_store": {"T", "R", "I", "D"},
    "data_flow": {"T", "I", "D"},
}


@dataclass(frozen=True)
class Template:
    id: str
    stride: str
    applies_to: tuple[str, ...]
    title: str
    description: str
    mitigations: tuple[str, ...]
    tests: tuple[str, ...]
    tags: tuple[str, ...] = field(default_factory=tuple)  # empty means generic
    severity: str = "Medium"


LIBRARY: tuple[Template, ...] = (
    # Generic, per element type
    Template(
        "TM-S01",
        "S",
        ("external_entity",),
        "Impersonation of {name}",
        "A caller presents stolen or forged credentials and is treated as {name}.",
        (
            "Strong authentication (MFA for humans, mTLS or signed tokens for services)",
            "Short-lived tokens with audience and issuer checks",
        ),
        (
            "Send a request to the endpoints {name} uses with no credentials; expect 401.",
            "Replay an expired token and a token minted for another audience; expect 401.",
        ),
    ),
    Template(
        "TM-R01",
        "R",
        ("external_entity", "process"),
        "Actions by {name} cannot be attributed",
        "Security relevant actions are not logged with actor, time, and outcome, so disputes and incidents "
        "cannot be reconstructed.",
        (
            "Structured audit log with actor, action, object, result, and request ID",
            "Ship logs to a store the application cannot modify",
        ),
        (
            "Perform a privileged action and confirm one audit event with actor, target, and result.",
            "Confirm the application role has no delete permission on the audit store.",
        ),
    ),
    Template(
        "TM-T01",
        "T",
        ("process",),
        "Input to {name} alters its behaviour",
        "Untrusted input reaches an interpreter (SQL, shell, template, deserializer) inside {name}.",
        (
            "Parameterised queries and safe APIs",
            "Schema validation at the boundary",
            "No native deserialisation of untrusted data",
        ),
        (
            "Run SAST rules for injection sinks on {name} and resolve every hit.",
            "Add unit tests that send quote, angle bracket, and null byte input to each parser and assert it is "
            "rejected or treated as data.",
        ),
    ),
    Template(
        "TM-I01",
        "I",
        ("process",),
        "{name} leaks internal detail in errors",
        "Stack traces, SQL errors, or internal hostnames are returned to callers.",
        ("Generic error responses with a correlation ID", "Detailed errors only in server logs"),
        ("Trigger a validation error and a server error; confirm the response has no stack trace or internal names.",),
    ),
    Template(
        "TM-D01",
        "D",
        ("process",),
        "{name} can be exhausted by request volume or size",
        "Unbounded request rates, payload sizes, or expensive queries let one caller degrade service.",
        ("Rate limits per identity and per IP", "Request size and pagination limits", "Timeouts on downstream calls"),
        (
            "In a test environment, exceed the documented rate limit and confirm 429 responses.",
            "Send a body above the size limit and confirm a 413 without high CPU or memory use.",
        ),
    ),
    Template(
        "TM-E01",
        "E",
        ("process",),
        "Missing authorisation checks in {name}",
        "Object level or function level authorisation is missing, so a user acts on data or functions they do not own.",
        (
            "Deny by default authorisation enforced server side on every request",
            "Ownership check on every object lookup",
            "Central policy, not per-handler ad hoc checks",
        ),
        (
            "With two test users, request user B's objects using user A's session; expect 403 or 404.",
            "Call every admin route with a normal user session; expect 403.",
        ),
    ),
    Template(
        "TM-T02",
        "T",
        ("data_store",),
        "Unauthorised modification of {name}",
        "Records in {name} are changed outside approved code paths, by over-privileged service accounts or operators.",
        (
            "Least privilege database roles per service",
            "Change auditing on sensitive tables",
            "Integrity checks on critical records",
        ),
        ("List the grants for each service account on {name}; confirm no DDL or broad write rights.",),
    ),
    Template(
        "TM-I02",
        "I",
        ("data_store",),
        "Exposure of data at rest in {name}",
        "Backups, snapshots, or the store itself are readable by people or systems that should not see the data.",
        ("Encryption at rest with managed keys", "Private network access only", "Restricted backup access"),
        (
            "Confirm {name} has no public endpoint and that encryption at rest is enabled in the config.",
            "Confirm backup and snapshot sharing is limited to the owning account.",
        ),
    ),
    Template(
        "TM-D02",
        "D",
        ("data_store",),
        "{name} unavailable or lost",
        "Storage fills, connections are exhausted, or data is deleted without a tested restore.",
        ("Connection pooling and quotas", "Backups with a tested restore", "Deletion protection"),
        ("Restore the latest backup of {name} into a test environment and time it against the RTO.",),
    ),
    Template(
        "TM-R02",
        "R",
        ("data_store",),
        "Changes to {name} not traceable",
        "There is no record of who changed or deleted data.",
        ("Row level audit columns or change data capture for sensitive entities",),
        ("Update a sensitive record and confirm the change is traceable to an actor.",),
    ),
    Template(
        "TM-T03",
        "T",
        ("data_flow",),
        "Tampering with data in transit on {name}",
        "Traffic on {name} is modified because it is unencrypted or certificates are not validated.",
        ("TLS 1.2+ with certificate validation", "mTLS or message signing for service to service calls"),
        ("Confirm the client for {name} fails when presented with an untrusted certificate.",),
    ),
    Template(
        "TM-I03",
        "I",
        ("data_flow",),
        "Eavesdropping on {name}",
        "Sensitive data on {name} is visible to anyone on the network path, or ends up in proxy and access logs.",
        ("Encrypt in transit", "Keep secrets and tokens out of URLs and query strings"),
        ("Inspect access logs for {name}; confirm no tokens, passwords, or personal data in URLs.",),
    ),
    Template(
        "TM-D03",
        "D",
        ("data_flow",),
        "{name} interrupted or flooded",
        "The flow has no retry limits, back pressure, or timeouts, so a slow peer stalls the caller.",
        ("Timeouts, bounded retries with backoff, circuit breakers",),
        ("Make the downstream for {name} slow in a test environment and confirm the caller times out cleanly.",),
    ),
    # Tag driven
    Template(
        "TM-S10",
        "S",
        ("process", "external_entity"),
        "Credential stuffing and weak login on {name}",
        "Login accepts reused or guessed passwords at scale.",
        ("MFA", "Breached password check", "Login throttling per account and per IP", "Uniform login errors"),
        (
            "Attempt 20 failed logins for one test account and confirm throttling or step-up.",
            "Confirm the error message is identical for unknown user and wrong password.",
        ),
        tags=("auth", "identity", "login"),
        severity="High",
    ),
    Template(
        "TM-S11",
        "S",
        ("process",),
        "Session or token weaknesses in {name}",
        "Tokens are long lived, not bound to audience, accepted with alg none, or not revoked on logout.",
        (
            "Short access token lifetime with refresh rotation",
            "Validate alg, iss, aud, exp",
            "Server side revocation on logout and password change",
        ),
        ("Log out, then reuse the old token; expect 401.", "Send a token with alg none; expect 401."),
        tags=("auth", "identity", "api", "jwt"),
        severity="High",
    ),
    Template(
        "TM-E10",
        "E",
        ("process",),
        "Cross-tenant data access in {name}",
        "Tenant ID is taken from client input or not applied to every query, so one tenant reads another's data.",
        (
            "Derive tenant from the authenticated identity",
            "Tenant filter enforced in the data layer",
            "Row level security where the database supports it",
        ),
        ("With users in two tenants, call list and detail endpoints across tenants; expect no cross-tenant data.",),
        tags=("multi-tenant", "saas"),
        severity="Critical",
    ),
    Template(
        "TM-E11",
        "E",
        ("process",),
        "Admin functions reachable by normal users in {name}",
        "Admin routes rely on hidden UI rather than server side role checks.",
        ("Separate admin app or route prefix with enforced role checks", "MFA and IP allowlist for admin access"),
        ("Call each admin endpoint with a non-admin session; expect 403.",),
        tags=("admin",),
        severity="High",
    ),
    Template(
        "TM-T10",
        "T",
        ("process",),
        "Business logic abuse in payment flows of {name}",
        "Amounts, currency, or state transitions are trusted from the client, or the same request is processed twice.",
        (
            "Server side price and amount calculation",
            "Idempotency keys on money movement",
            "Explicit state machine for order or transfer status",
            "Limits and velocity checks",
        ),
        (
            "Replay the same transfer request with the same idempotency key; confirm one transfer.",
            "Submit a negative and a zero amount; expect rejection.",
            "Submit two concurrent transfers that together exceed the balance; confirm only one succeeds.",
        ),
        tags=("payment", "financial", "money"),
        severity="Critical",
    ),
    Template(
        "TM-S12",
        "S",
        ("process", "external_entity"),
        "Forged webhook calls to {name}",
        "Webhook endpoints accept unsigned callbacks, so anyone can post fake events.",
        (
            "Verify provider signatures with a constant time compare",
            "Reject old timestamps",
            "Idempotent event handling",
        ),
        (
            "Post a webhook with an invalid signature; expect 401 and no state change.",
            "Replay a valid event older than the tolerance window; expect rejection.",
        ),
        tags=("webhook",),
        severity="High",
    ),
    Template(
        "TM-T11",
        "T",
        ("process", "data_store"),
        "Malicious file upload to {name}",
        "Uploaded files are stored with user controlled names or types, served from the app origin, "
        "or parsed unsafely.",
        (
            "Allowlist types by content, not extension",
            "Random storage names",
            "Serve from a separate domain",
            "Size limits and malware scanning",
        ),
        (
            "Upload a file whose extension and content type disagree; expect rejection.",
            "Confirm uploaded files are served with Content-Disposition attachment from a separate origin.",
        ),
        tags=("upload", "files", "object-storage"),
        severity="High",
    ),
    Template(
        "TM-I10",
        "I",
        ("data_store",),
        "Public exposure of {name}",
        "Bucket or container policies allow public listing or reads.",
        ("Block public access at the account level", "Pre-signed URLs with short expiry for downloads"),
        ("Review the bucket policy and public access block settings in your IaC for {name}.",),
        tags=("object-storage", "s3", "blob"),
        severity="High",
    ),
    Template(
        "TM-I11",
        "I",
        ("data_store", "process"),
        "Personal data over-collection or over-exposure in {name}",
        "Responses or exports return more personal data than the caller needs; logs capture PII.",
        ("Response allowlists (DTOs)", "Field level masking", "Log redaction", "Retention limits"),
        (
            "Compare API responses with the UI fields actually shown; remove anything unused.",
            "Search logs for email addresses and national ID patterns.",
        ),
        tags=("pii", "personal-data", "health"),
        severity="High",
    ),
    Template(
        "TM-E12",
        "E",
        ("process",),
        "Server side request forgery from {name}",
        "{name} fetches URLs supplied by users and can be pointed at internal services or cloud metadata.",
        (
            "Allowlist destinations",
            "Block private and link local ranges after DNS resolution",
            "IMDSv2 only on cloud hosts",
        ),
        ("Unit test the URL validator against internal, link local, and redirect cases.",),
        tags=("url-fetch", "integration"),
        severity="High",
    ),
    Template(
        "TM-T12",
        "T",
        ("data_store", "process"),
        "Message tampering or replay on {name}",
        "Consumers trust any message on the queue; there is no producer authentication or de-duplication.",
        ("Per-producer credentials and topic ACLs", "Message signing for high value events", "Idempotent consumers"),
        ("Publish a duplicate message in a test environment; confirm it is processed once.",),
        tags=("queue", "event-bus"),
        severity="Medium",
    ),
    Template(
        "TM-I12",
        "I",
        ("process", "external_entity"),
        "Prompt injection and data leakage via {name}",
        "Untrusted text reaches the model, which then reveals system prompts or other users' data, or triggers tools.",
        (
            "Treat model output as untrusted",
            "No secrets in prompts",
            "Per-user retrieval scoping",
            "Human approval for side effecting tool calls",
        ),
        (
            "Feed documents containing instructions to the retrieval pipeline in a test tenant; confirm the "
            "assistant does not follow them or reveal other tenants' content.",
        ),
        tags=("llm", "ai"),
        severity="High",
    ),
    Template(
        "TM-E13",
        "E",
        ("process",),
        "Excessive agency of the model integration in {name}",
        "The model can call tools with broad permissions, so a manipulated response causes real changes.",
        ("Least privilege tool scopes", "Allowlisted actions", "Confirmation for writes"),
        ("List every tool the model can call and confirm each has the narrowest scope and a write confirmation.",),
        tags=("llm", "ai", "agent"),
        severity="High",
    ),
    Template(
        "TM-I13",
        "I",
        ("external_entity", "process"),
        "Sensitive data stored insecurely on {name}",
        "Tokens or personal data are kept in plain local storage, logs, or backups on the device.",
        ("Keychain or Keystore for secrets", "Exclude sensitive files from backups", "No secrets in app bundle"),
        ("Inspect the app sandbox on a test device after login; confirm no tokens in plain files or preferences.",),
        tags=("mobile",),
        severity="High",
    ),
    Template(
        "TM-T13",
        "T",
        ("process",),
        "Client side controls trusted by {name}",
        "Prices, roles, feature flags, or validation live only in the client and the server accepts whatever it sends.",
        ("Re-validate everything on the server", "Never accept role or price fields from the client"),
        (
            "Using an API client, send requests the UI would never produce (extra role field, altered price); "
            "confirm the server ignores or rejects them.",
        ),
        tags=("api",),
        severity="High",
    ),
    Template(
        "TM-I14",
        "I",
        ("process",),
        "Secrets exposed from {name}",
        "Credentials are in code, images, environment dumps, or CI logs.",
        ("Secrets manager with short lived credentials", "Secret scanning in CI and pre-commit"),
        ("Run a secret scanner over the repository history and the built image for {name}.",),
        tags=("internet-facing", "api", "ci"),
        severity="High",
    ),
)
