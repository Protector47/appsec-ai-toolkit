# Scanner triage

14 raw findings, 2 duplicates removed, 10 clusters. Likely real: 6. Needs review: 3. Likely false positive: 1.

## Work queue

| # | Score | Severity | Kind | Cluster | Hits | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 92 | High | secret | AWS Access Key ID Value detected. | 1 | Likely real |
| 2 | 81.6 | Critical | sca | 1 advisory in zlib1g 1:1.2.13.dfsg-1 | 1 | Needs review |
| 3 | 74 | High | sca | 2 advisories in jinja2 3.1.2 | 2 | Likely real |
| 4 | 67 | High | sca | 1 advisory in libc6 2.36-9+deb12u4 | 1 | Likely real |
| 5 | 64 | High | sast | Detected possible formatted SQL query. Use parameterized queries instead. | 2 | Likely real |
| 6 | 62 | High | iac | Image user should not be 'root' | 1 | Likely real |
| 7 | 62 | High | sast | Detected JWT token decoded with 'verify=False'. This bypasses signature checks. | 1 | Likely real |
| 8 | 25.6 | Medium | sca | 1 advisory in requests 2.31.0 | 1 | Needs review |
| 9 | 21.6 | Medium | sast | Found a template created with string formatting. This is susceptible to server-side template injection. | 1 | Needs review |
| 10 | 5.4 | Medium | sast | Detected MD5 hash algorithm which is considered insecure. | 1 | Likely false positive |

## Details

### 1. AWS Access Key ID Value detected

- Cluster: `C-85f455b5` (secret, rule `generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value`, tools: semgrep)
- CWE: CWE-798
- Locations: `deploy/settings.py:3`
- Verdict: Likely real (rules). Treat any committed secret as exposed until rotated.
- Fix: Revoke and rotate the credential first, then remove it from the code and the git history.

### 2. 1 advisory in zlib1g 1:1.2.13.dfsg-1

- Cluster: `C-7f50206c` (sca, rule `zlib1g@1:1.2.13.dfsg-1`, tools: trivy)
- Advisories: CVE-2023-45853
- Locations: `shop-api:2.4.0 (debian 12.5)`
- Verdict: Needs review (rules). No fixed version. Reachability decides the priority.
- Fix: No fixed release of zlib1g is published. Check if the vulnerable function is reachable, then pin, patch, or replace the package.

### 3. 2 advisories in jinja2 3.1.2

- Cluster: `C-9a29394e` (sca, rule `jinja2@3.1.2`, tools: osv-scanner, trivy)
- Advisories: CVE-2024-22195, CVE-2024-56326, GHSA-h5c8-rqwp-cp95, GHSA-q2x7-8rv6-6q7h
- CWE: CWE-693
- Locations: `requirements.txt`
- Verdict: Likely real (rules). Reported independently by more than one tool.
- Fix: Upgrade jinja2 from 3.1.2 to 3.1.5 or later.

### 4. 1 advisory in libc6 2.36-9+deb12u4

- Cluster: `C-a389ab27` (sca, rule `libc6@2.36-9+deb12u4`, tools: trivy)
- Advisories: CVE-2024-2961
- Locations: `shop-api:2.4.0 (debian 12.5)`
- Verdict: Likely real (rules). Production path, default rule confidence.
- Fix: Upgrade libc6 from 2.36-9+deb12u4 to 2.36-9+deb12u6 or later.

### 5. Detected possible formatted SQL query. Use parameterized queries instead

- Cluster: `C-8ea1b2db` (sast, rule `python.lang.security.audit.formatted-sql-query.formatted-sql-query`, tools: semgrep)
- CWE: CWE-89
- Locations: `app/orders.py:42`, `app/orders.py:88`
- Verdict: Likely real (rules). Production path, default rule confidence.
- Fix: Use parameterised queries or the ORM query builder; never build SQL with string formatting.

### 6. Image user should not be 'root'

- Cluster: `C-184e54ab` (iac, rule `DS002`, tools: trivy)
- Locations: `Dockerfile:1`
- Verdict: Likely real (rules). Production path, default rule confidence.
- Fix: Add 'USER &lt;non root user name&gt;' line to the Dockerfile

### 7. Detected JWT token decoded with 'verify=False'. This bypasses signature checks

- Cluster: `C-e0967a61` (sast, rule `python.jwt.security.unverified-jwt-decode.unverified-jwt-decode`, tools: semgrep)
- CWE: CWE-287
- Locations: `app/auth.py:17`
- Verdict: Likely real (rules). Production path, default rule confidence.
- Fix: Verify signature, issuer, audience, and expiry on every token. Never disable verification.

### 8. 1 advisory in requests 2.31.0

- Cluster: `C-01743e9b` (sca, rule `requests@2.31.0`, tools: osv-scanner)
- Advisories: CVE-2024-35195, GHSA-9wx4-h78v-vm56
- Locations: `requirements.txt`
- Verdict: Needs review (rules). Production path, default rule confidence.
- Fix: Upgrade requests from 2.31.0 to 2.32.0 or later.

### 9. Found a template created with string formatting. This is susceptible to server-side template injection

- Cluster: `C-665d171d` (sast, rule `python.flask.security.audit.render-template-string.render-template-string`, tools: semgrep)
- CWE: CWE-96
- Locations: `app/render.py:9`
- Verdict: Needs review (rules). Rule confidence is LOW for every hit. Confirm data flow from untrusted input before fixing.
- Fix: Do not build templates or code from user input. Pass user data as template variables.

### 10. Detected MD5 hash algorithm which is considered insecure

- Cluster: `C-76e08775` (sast, rule `python.lang.security.audit.insecure-hash-algorithms.insecure-hash-algorithm-md5`, tools: semgrep)
- CWE: CWE-327
- Locations: `tests/test_orders.py:12`
- Verdict: Likely false positive (rules). Every location is in test, example, docs, or vendored code that does not ship.
- Fix: Confirm the code does not ship, then exclude the path in the scanner config instead of fixing it.
