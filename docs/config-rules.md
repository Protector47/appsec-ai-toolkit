# config-check rule catalog

Every rule runs on a local file. Nothing is fetched, resolved, or connected to. File type is detected from the name and content; force it with `--kind` when detection guesses wrong.

Skip a rule with `--ignore RULE_ID` (repeatable). Drop low noise with `--min-severity medium`.

## nginx (`nginx`)

Detected for `*.conf` files and names containing `nginx` that have `server`, `http`, or `location` blocks.

| Rule | Severity | Checks |
| --- | --- | --- |
| NGX001 | Low | `server_tokens` missing or not `off` |
| NGX002 | High | `ssl_protocols` includes SSLv2, SSLv3, TLSv1, or TLSv1.1 |
| NGX003 | High | `ssl_ciphers` allows RC4, DES, 3DES, MD5, NULL, EXPORT, or anonymous suites |
| NGX004 | Medium | `autoindex on` |
| NGX005 | Medium | TLS listener without a `Strict-Transport-Security` header |
| NGX006 | Low | No `X-Content-Type-Options` header |
| NGX007 | Low | Neither CSP `frame-ancestors` nor `X-Frame-Options` |
| NGX008 | Medium | Port 80 listener with no redirect to HTTPS |
| NGX009 | Low | `client_max_body_size 0` (unlimited) |
| NGX010 | High | `location /x` (no trailing slash) with `alias /path/` (with slash), which allows `/x../` traversal |

The parser is intentionally simple. It handles comments, inline directives, and nested blocks, but it does not follow `include` files. Point the tool at each included file as well.

## Dockerfile (`dockerfile`)

Detected for `Dockerfile*`, `Containerfile*`, and `*.dockerfile`. User and healthcheck rules look at the final build stage only.

| Rule | Severity | Checks |
| --- | --- | --- |
| DKR001 | High | Final stage has no `USER`, or the last `USER` is root or 0 |
| DKR002 | Medium | `FROM` without a version tag, or with `:latest`, and no digest |
| DKR003 | Medium | `ADD` with a remote URL |
| DKR004 | High | `ENV` or `ARG` named like a secret (password, token, key, credential) |
| DKR005 | High | `curl` or `wget` piped into a shell |
| DKR006 | Info | No `HEALTHCHECK` in the final stage |
| DKR007 | Low | `sudo` in a `RUN` step |
| DKR008 | Medium | `chmod 777` |
| DKR009 | Medium | `EXPOSE 22` |

## Kubernetes workloads (`kubernetes`)

Detected for YAML with `apiVersion` and `kind`. Covers Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and CronJob, including multi document files. Rules follow the Pod Security Standards restricted profile.

| Rule | Severity | Checks |
| --- | --- | --- |
| K8S000 | Info | Manifest does not parse |
| K8S001 | Critical | `privileged: true` |
| K8S002 | Medium | `allowPrivilegeEscalation` not set to false |
| K8S003 | High / Medium | `runAsUser: 0` (High), or `runAsNonRoot` not true on pod or container (Medium) |
| K8S004 | Low | `readOnlyRootFilesystem` not true |
| K8S005 | High / Low | Dangerous capability added (SYS_ADMIN, NET_ADMIN, ALL, and others), or ALL not dropped |
| K8S006 | High | `hostNetwork`, `hostPID`, or `hostIPC` |
| K8S007 | Critical / High | `hostPath` volume; Critical for `/` and container runtime sockets |
| K8S008 | Low | Missing CPU or memory limits |
| K8S009 | Medium | Image not pinned to a tag or digest |
| K8S010 | Low | `automountServiceAccountToken` not false |
| K8S011 | High | Literal secret in `env[].value` |
| K8S012 | Low | No seccomp profile (RuntimeDefault or Localhost) |

## docker compose (`compose`)

Detected for YAML files with `compose` in the name, or a top level `services:` key.

| Rule | Severity | Checks |
| --- | --- | --- |
| CMP001 | Critical | `privileged: true` |
| CMP002 | Critical | Docker socket mounted into a service |
| CMP003 | High | `network_mode: host` |
| CMP004 | Medium | Database, cache, broker, or Docker API port published on all interfaces |
| CMP005 | High | Literal secret in `environment` |
| CMP006 | Medium | Image not pinned |
| CMP007 | High | Dangerous capability in `cap_add` |

## AWS IAM and resource policies (`aws-iam-policy`)

Detected for JSON with a `Statement` key. Only `Allow` statements are evaluated.

| Rule | Severity | Checks |
| --- | --- | --- |
| IAM001 | Critical | `Action: *` on `Resource: *` |
| IAM002 | High | Service wide wildcard such as `s3:*` |
| IAM003 | Critical | `Principal: *` with no `Condition` |
| IAM004 | High | `iam:PassRole` on any resource |
| IAM005 | Medium | `Allow` with `NotAction` |
| IAM006 | High | `kms:Decrypt` or `secretsmanager:GetSecretValue` on any resource with no condition |

## OpenSSH server (`sshd`)

Detected for files named `sshd_config*` or ending in `.sshd`. Uses the first value of each keyword, like sshd does, and stops at the first `Match` block. OpenSSH defaults are applied when a keyword is missing.

| Rule | Severity | Checks |
| --- | --- | --- |
| SSH001 | High | `PermitRootLogin yes` |
| SSH002 | Medium | Password authentication on (explicit or default) |
| SSH003 | Critical | `PermitEmptyPasswords yes` |
| SSH004 | Low | `X11Forwarding yes` |
| SSH005 | Medium | CBC ciphers, arcfour, 3DES, MD5 or SHA1 MACs, group1 or group14-sha1 KEX, DSA host keys |
| SSH006 | Low | `MaxAuthTries` above 4 (default is 6) |
| SSH007 | High | Protocol 1 enabled |

## Adding a rule set

A checker is a module in `src/appsec_ai/configcheck/` with a `KIND` string, `detect(path, text) -> bool`, and `check(path, text) -> list[Issue]`. Register it in `engine.CHECKERS` and add an insecure and a hardened example under `examples/configs/`. The tests assert that the insecure file triggers every rule and the hardened file triggers none.
