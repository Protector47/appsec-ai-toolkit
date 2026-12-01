# Config hardening results

Files scanned: 6. Issues: 50 (7 critical, 17 high, 14 medium, 11 low, 1 info).

| Severity | Rule | Location | Issue | Fix |
| --- | --- | --- | --- | --- |
| Critical | K8S001 | `examples/configs/insecure/deployment.yaml:21` | Privileged container | Remove `privileged: true`. Grant specific capabilities if truly needed. |
| Critical | K8S007 | `examples/configs/insecure/deployment.yaml:35` | hostPath volume | Use a PersistentVolumeClaim, configMap, or emptyDir instead of mounting the node filesystem. |
| Critical | CMP002 | `examples/configs/insecure/docker-compose.yml:11` | Docker socket mounted | Do not mount the Docker socket. It is root on the host. Use a socket proxy with a strict allowlist. |
| Critical | CMP001 | `examples/configs/insecure/docker-compose.yml:20` | Privileged service | Remove `privileged: true` and add only the capabilities you need. |
| Critical | IAM001 | `examples/configs/insecure/iam-policy.json:5` | Full admin: Action \* on Resource \* | Replace with the specific actions and resource ARNs the workload uses. IAM Access Analyzer can generate a policy from CloudTrail activity. |
| Critical | IAM003 | `examples/configs/insecure/iam-policy.json:17` | Public principal without condition | Restrict Principal to specific accounts or add a Condition such as aws:SourceArn, aws:SourceAccount, or aws:PrincipalOrgID. |
| Critical | SSH003 | `examples/configs/insecure/sshd_config:5` | Empty passwords permitted | Set `PermitEmptyPasswords no`. |
| High | DKR001 | `examples/configs/insecure/Dockerfile:2` | Container runs as root | Create an unprivileged user and add `USER app` (or a numeric UID) before CMD. |
| High | DKR004 | `examples/configs/insecure/Dockerfile:3` | Secret-like value in ENV | Use BuildKit secrets (`RUN --mount=type=secret`) or inject at runtime. ENV and ARG values persist in image history. |
| High | DKR005 | `examples/configs/insecure/Dockerfile:5` | Pipe-to-shell install | Download the script, verify its checksum or signature, then run it. |
| High | K8S006 | `examples/configs/insecure/deployment.yaml:16` | hostNetwork enabled | Remove `hostNetwork: true`. Host namespaces break the container boundary. |
| High | K8S003 | `examples/configs/insecure/deployment.yaml:22` | Container runs as UID 0 | Run as a non-zero UID and set `runAsNonRoot: true`. |
| High | K8S005 | `examples/configs/insecure/deployment.yaml:24` | Dangerous capability added | Drop the capability. Restricted profile allows only NET\_BIND\_SERVICE. |
| High | K8S011 | `examples/configs/insecure/deployment.yaml:27` | Secret in plain env value | Use `valueFrom.secretKeyRef` or a mounted secret. |
| High | CMP005 | `examples/configs/insecure/docker-compose.yml:7` | Secret in plain environment value | Use compose `secrets:` or an env file kept out of version control. |
| High | CMP005 | `examples/configs/insecure/docker-compose.yml:16` | Secret in plain environment value | Use compose `secrets:` or an env file kept out of version control. |
| High | CMP003 | `examples/configs/insecure/docker-compose.yml:21` | Host network mode | Use a bridge network and publish only the ports you need. |
| High | CMP007 | `examples/configs/insecure/docker-compose.yml:22` | Dangerous capability added | Remove the capability, or isolate the service on its own host. |
| High | IAM002 | `examples/configs/insecure/iam-policy.json:11` | Service-wide wildcard action | List the specific actions needed. |
| High | IAM004 | `examples/configs/insecure/iam-policy.json:11` | iam:PassRole on any role | Scope PassRole to specific role ARNs and add an iam:PassedToService condition. |
| High | NGX002 | `examples/configs/insecure/nginx.conf:16` | Legacy TLS/SSL protocol enabled | Use `ssl_protocols TLSv1.2 TLSv1.3;`. |
| High | NGX003 | `examples/configs/insecure/nginx.conf:17` | Weak cipher suites allowed | Use the Mozilla intermediate cipher list and set `ssl_prefer_server_ciphers off;` for TLS 1.3. |
| High | NGX010 | `examples/configs/insecure/nginx.conf:25` | Alias path traversal (missing trailing slash on location) | Make the location end with a slash: `location /static/ { alias /srv/app/static/; }`. |
| High | SSH001 | `examples/configs/insecure/sshd_config:3` | Root login permitted | Set `PermitRootLogin no` and use sudo from named accounts. |
| Medium | DKR002 | `examples/configs/insecure/Dockerfile:2` | Base image not pinned | Pin a version tag, ideally with a digest: `FROM image:1.2.3@sha256:...`. |
| Medium | DKR003 | `examples/configs/insecure/Dockerfile:4` | ADD fetches a remote URL | Download in a RUN step and verify a checksum, or COPY a vetted local file. |
| Medium | DKR008 | `examples/configs/insecure/Dockerfile:6` | World-writable permissions | Grant only what the runtime user needs, e.g. `chown app:app` and `chmod 750`. |
| Medium | DKR009 | `examples/configs/insecure/Dockerfile:10` | SSH port exposed | Do not run sshd in containers. Use `docker exec` or `kubectl exec` for access. |
| Medium | K8S009 | `examples/configs/insecure/deployment.yaml:19` | Image not pinned | Pin a version tag and preferably a digest. |
| Medium | K8S002 | `examples/configs/insecure/deployment.yaml:20` | Privilege escalation allowed | Set `allowPrivilegeEscalation: false`. |
| Medium | CMP006 | `examples/configs/insecure/docker-compose.yml:4` | Image not pinned | Pin a version tag or digest. |
| Medium | CMP004 | `examples/configs/insecure/docker-compose.yml:15` | PostgreSQL port published on all interfaces | Bind to loopback (`127.0.0.1:5432:5432`) or drop the port mapping. |
| Medium | NGX005 | `examples/configs/insecure/nginx.conf:1` | HSTS header missing on TLS server | Add `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`. |
| Medium | NGX008 | `examples/configs/insecure/nginx.conf:4` | Plain HTTP listener without HTTPS redirect | Redirect port 80 to HTTPS: `return 301 https://$host$request_uri;`. |
| Medium | NGX004 | `examples/configs/insecure/nginx.conf:21` | Directory listing enabled | Set `autoindex off;` unless the directory is meant to be public and browsable. |
| Medium | SSH002 | `examples/configs/insecure/sshd_config:4` | Password authentication enabled | Set `PasswordAuthentication no` and use keys or certificates. |
| Medium | SSH005 | `examples/configs/insecure/sshd_config:8` | Weak algorithms in ciphers | Use the algorithm lists from ssh-audit or the Mozilla OpenSSH guideline. |
| Medium | SSH005 | `examples/configs/insecure/sshd_config:9` | Weak algorithms in macs | Use the algorithm lists from ssh-audit or the Mozilla OpenSSH guideline. |
| Low | K8S010 | `examples/configs/insecure/deployment.yaml:15` | Service account token auto-mounted | Set `automountServiceAccountToken: false` unless the pod calls the Kubernetes API. |
| Low | K8S008 | `examples/configs/insecure/deployment.yaml:18` | Missing resource limits | Set `resources.limits` so one pod cannot starve the node. |
| Low | K8S012 | `examples/configs/insecure/deployment.yaml:18` | No seccomp profile | Set `seccompProfile: {type: RuntimeDefault}` on the pod securityContext. |
| Low | K8S004 | `examples/configs/insecure/deployment.yaml:20` | Writable root filesystem | Set `readOnlyRootFilesystem: true` and mount emptyDir for paths that need writes. |
| Low | K8S005 | `examples/configs/insecure/deployment.yaml:20` | Capabilities not dropped | Add `capabilities: {drop: [ALL]}`. |
| Low | NGX001 | `examples/configs/insecure/nginx.conf:1` | server\_tokens is not off | Add `server_tokens off;` in the http block so error pages and the Server header omit the version. |
| Low | NGX006 | `examples/configs/insecure/nginx.conf:1` | X-Content-Type-Options header missing | Add `add_header X-Content-Type-Options "nosniff" always;`. |
| Low | NGX007 | `examples/configs/insecure/nginx.conf:1` | No clickjacking protection header | Add `add_header Content-Security-Policy "frame-ancestors 'self'" always;` (or X-Frame-Options DENY). |
| Low | NGX009 | `examples/configs/insecure/nginx.conf:18` | Unlimited request body size | Set a limit that matches the largest legitimate upload, e.g. `10m`. |
| Low | SSH004 | `examples/configs/insecure/sshd_config:6` | X11 forwarding enabled | Set `X11Forwarding no` unless users need it. |
| Low | SSH006 | `examples/configs/insecure/sshd_config:7` | High MaxAuthTries | Set `MaxAuthTries 3` or 4. |
| Info | DKR006 | `examples/configs/insecure/Dockerfile:2` | No HEALTHCHECK | Add a HEALTHCHECK, or rely on orchestrator probes and ignore this rule. |
