"""OpenSSH server (sshd_config) rules."""

from __future__ import annotations

import re
from pathlib import Path

from ..severity import Severity
from .base import Issue

KIND = "sshd"
WEAK_ALGOS = re.compile(
    r"(?i)(-cbc\b|arcfour|3des|blowfish|hmac-md5|hmac-sha1\b|hmac-sha1-96|umac-64@|diffie-hellman-group1|"
    r"diffie-hellman-group14-sha1|ssh-dss)"
)


def detect(path: Path, text: str) -> bool:
    return "sshd_config" in path.name.lower() or path.suffix.lower() == ".sshd"


def _settings(text: str) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower().startswith("match "):
            break  # global settings only; Match blocks override per user or host
        key, _, value = line.partition(" ")
        key = key.lower()
        if key not in out:  # sshd uses the first value it sees
            out[key] = (value.strip(), idx)
    return out


def check(path: Path, text: str) -> list[Issue]:
    f = str(path)
    s = _settings(text)
    issues: list[Issue] = []

    def val(key: str, default: str) -> tuple[str, int]:
        return s.get(key, (default, 1))

    v, line = val("permitrootlogin", "prohibit-password")
    if v.lower() == "yes":
        issues.append(
            Issue(
                "SSH001",
                "Root login permitted",
                Severity.HIGH,
                f,
                line,
                f"PermitRootLogin {v}",
                "Set `PermitRootLogin no` and use sudo from named accounts.",
            )
        )
    v, line = val("passwordauthentication", "yes")
    if v.lower() == "yes":
        issues.append(
            Issue(
                "SSH002",
                "Password authentication enabled",
                Severity.MEDIUM,
                f,
                line,
                f"PasswordAuthentication {v}" + ("" if "passwordauthentication" in s else " (default)"),
                "Set `PasswordAuthentication no` and use keys or certificates.",
            )
        )
    v, line = val("permitemptypasswords", "no")
    if v.lower() == "yes":
        issues.append(
            Issue(
                "SSH003",
                "Empty passwords permitted",
                Severity.CRITICAL,
                f,
                line,
                "PermitEmptyPasswords yes",
                "Set `PermitEmptyPasswords no`.",
            )
        )
    v, line = val("x11forwarding", "no")
    if v.lower() == "yes":
        issues.append(
            Issue(
                "SSH004",
                "X11 forwarding enabled",
                Severity.LOW,
                f,
                line,
                "X11Forwarding yes",
                "Set `X11Forwarding no` unless users need it.",
            )
        )
    for key in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms"):
        if key in s:
            v, line = s[key]
            weak = sorted({m.group(0).lower() for m in WEAK_ALGOS.finditer(v)})
            if weak:
                issues.append(
                    Issue(
                        "SSH005",
                        f"Weak algorithms in {key}",
                        Severity.MEDIUM,
                        f,
                        line,
                        ", ".join(weak),
                        "Use the algorithm lists from ssh-audit or the Mozilla OpenSSH guideline.",
                        ["https://infosec.mozilla.org/guidelines/openssh"],
                    )
                )
    v, line = val("maxauthtries", "6")
    if v.isdigit() and int(v) > 4:
        issues.append(
            Issue(
                "SSH006", "High MaxAuthTries", Severity.LOW, f, line, f"MaxAuthTries {v}", "Set `MaxAuthTries 3` or 4."
            )
        )
    v, line = val("protocol", "2")
    if "1" in v.split(","):
        issues.append(
            Issue(
                "SSH007",
                "SSH protocol 1 enabled",
                Severity.HIGH,
                f,
                line,
                f"Protocol {v}",
                "Remove the Protocol line. Modern OpenSSH supports only protocol 2.",
            )
        )
    return issues
