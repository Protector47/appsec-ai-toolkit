"""nginx configuration rules."""

from __future__ import annotations

import re
from pathlib import Path

from ..severity import Severity
from .base import Issue, line_of

KIND = "nginx"

_DIRECTIVE = re.compile(r"(?:^|(?<=[{};]))\s*([a-z_][a-z0-9_]*)\s+([^;{}]*?)\s*;", re.M)
_LOCATION_ALIAS = re.compile(r"location\s+(?:\^~\s+)?(/[^\s{]*)\s*\{([^{}]*)\}", re.S)
_WEAK_CIPHERS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "aNULL", "eNULL", "RC2", "IDEA", "SEED")


def detect(path: Path, text: str) -> bool:
    name = path.name.lower()
    if "nginx" in name or name.endswith(".conf"):
        return bool(re.search(r"\b(server|http|location)\s*[^;]*\{", text))
    return False


def _strip_comments(text: str) -> str:
    return re.sub(r"#[^\n]*", lambda m: " " * len(m.group(0)), text)


def check(path: Path, text: str) -> list[Issue]:
    src = _strip_comments(text)
    f = str(path)
    issues: list[Issue] = []
    directives = [(m.group(1), m.group(2), m.start(1)) for m in _DIRECTIVE.finditer(src)]

    def find(name: str) -> list[tuple[str, int]]:
        return [(v, pos) for d, v, pos in directives if d == name]

    tokens = find("server_tokens")
    if not tokens or any(v.strip() != "off" for v, _ in tokens):
        pos = tokens[0][1] if tokens else 0
        issues.append(
            Issue(
                "NGX001",
                "server_tokens is not off",
                Severity.LOW,
                f,
                line_of(src, pos) if tokens else 1,
                tokens[0][0] if tokens else "server_tokens not set (defaults to on)",
                "Add `server_tokens off;` in the http block so error pages and the Server header omit the version.",
            )
        )

    for value, pos in find("ssl_protocols"):
        weak = [t for t in value.split() if t in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")]
        if weak:
            issues.append(
                Issue(
                    "NGX002",
                    "Legacy TLS/SSL protocol enabled",
                    Severity.HIGH,
                    f,
                    line_of(src, pos),
                    f"ssl_protocols {value}",
                    "Use `ssl_protocols TLSv1.2 TLSv1.3;`.",
                    ["https://ssl-config.mozilla.org/"],
                )
            )

    for value, pos in find("ssl_ciphers"):
        parts = [p for p in value.strip("'\"").split(":") if p and not p.startswith("!")]
        weak = sorted({w for w in _WEAK_CIPHERS for p in parts if w.upper() in p.upper()})
        if weak:
            issues.append(
                Issue(
                    "NGX003",
                    "Weak cipher suites allowed",
                    Severity.HIGH,
                    f,
                    line_of(src, pos),
                    f"ssl_ciphers includes {', '.join(weak)}",
                    "Use the Mozilla intermediate cipher list and set `ssl_prefer_server_ciphers off;` for TLS 1.3.",
                    ["https://ssl-config.mozilla.org/"],
                )
            )

    for value, pos in find("autoindex"):
        if value.strip() == "on":
            issues.append(
                Issue(
                    "NGX004",
                    "Directory listing enabled",
                    Severity.MEDIUM,
                    f,
                    line_of(src, pos),
                    "autoindex on",
                    "Set `autoindex off;` unless the directory is meant to be public and browsable.",
                )
            )

    tls = any("ssl" in v.split() or "443" in v for v, _ in find("listen"))
    headers = " ".join(v.lower() for v, _ in find("add_header"))
    if tls and "strict-transport-security" not in headers:
        issues.append(
            Issue(
                "NGX005",
                "HSTS header missing on TLS server",
                Severity.MEDIUM,
                f,
                1,
                "no add_header Strict-Transport-Security",
                'Add `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.',
                ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"],
            )
        )
    if "x-content-type-options" not in headers:
        issues.append(
            Issue(
                "NGX006",
                "X-Content-Type-Options header missing",
                Severity.LOW,
                f,
                1,
                "no add_header X-Content-Type-Options",
                'Add `add_header X-Content-Type-Options "nosniff" always;`.',
            )
        )
    if "content-security-policy" not in headers and "x-frame-options" not in headers:
        issues.append(
            Issue(
                "NGX007",
                "No clickjacking protection header",
                Severity.LOW,
                f,
                1,
                "neither Content-Security-Policy frame-ancestors nor X-Frame-Options is set",
                "Add `add_header Content-Security-Policy \"frame-ancestors 'self'\" always;` "
                "(or X-Frame-Options DENY).",
            )
        )

    plain = [pos for v, pos in find("listen") if re.match(r"^(\[::\]:)?(0\.0\.0\.0:)?80(\s|$)", v.strip())]
    if plain and not re.search(r"return\s+30[18]\s+https://", src):
        issues.append(
            Issue(
                "NGX008",
                "Plain HTTP listener without HTTPS redirect",
                Severity.MEDIUM,
                f,
                line_of(src, plain[0]),
                "listen 80 with no `return 301 https://...`",
                "Redirect port 80 to HTTPS: `return 301 https://$host$request_uri;`.",
            )
        )

    for value, pos in find("client_max_body_size"):
        if value.strip() == "0":
            issues.append(
                Issue(
                    "NGX009",
                    "Unlimited request body size",
                    Severity.LOW,
                    f,
                    line_of(src, pos),
                    "client_max_body_size 0",
                    "Set a limit that matches the largest legitimate upload, e.g. `10m`.",
                )
            )

    for m in _LOCATION_ALIAS.finditer(src):
        loc, body = m.group(1), m.group(2)
        alias = re.search(r"alias\s+([^;]+);", body)
        if alias and not loc.endswith("/") and alias.group(1).strip().endswith("/"):
            issues.append(
                Issue(
                    "NGX010",
                    "Alias path traversal (missing trailing slash on location)",
                    Severity.HIGH,
                    f,
                    line_of(src, m.start()),
                    f"location {loc} with alias {alias.group(1).strip()}",
                    f"Make the location end with a slash: `location {loc}/ {{ alias {alias.group(1).strip()}; }}`.",
                    ["https://github.com/yandex/gixy/blob/master/docs/en/plugins/aliastraversal.md"],
                )
            )
    return issues
