"""Dockerfile rules."""

from __future__ import annotations

import re
from pathlib import Path

from ..severity import Severity
from .base import SECRET_NAME, Issue

KIND = "dockerfile"


def detect(path: Path, text: str) -> bool:
    name = path.name.lower()
    return name.startswith(("dockerfile", "containerfile")) or name.endswith((".dockerfile", ".containerfile"))


def _instructions(text: str) -> list[tuple[int, str, str]]:
    """Join continuation lines and return (line, INSTRUCTION, args)."""
    out: list[tuple[int, str, str]] = []
    buf, start = "", 0
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = idx
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        parts = buf.strip().split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""
    if buf:
        parts = buf.strip().split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return out


def check(path: Path, text: str) -> list[Issue]:
    f = str(path)
    ins = _instructions(text)
    issues: list[Issue] = []
    stages = [i for i, (_, op, _) in enumerate(ins) if op == "FROM"]
    final = ins[stages[-1] :] if stages else ins

    for line, op, args in ins:
        if op == "FROM":
            image = args.split()[0] if args else ""
            if image.lower() != "scratch" and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    issues.append(
                        Issue(
                            "DKR002",
                            "Base image not pinned",
                            Severity.MEDIUM,
                            f,
                            line,
                            f"FROM {image}",
                            "Pin a version tag, ideally with a digest: `FROM image:1.2.3@sha256:...`.",
                        )
                    )
        elif op == "ADD" and re.search(r"https?://", args):
            issues.append(
                Issue(
                    "DKR003",
                    "ADD fetches a remote URL",
                    Severity.MEDIUM,
                    f,
                    line,
                    f"ADD {args}",
                    "Download in a RUN step and verify a checksum, or COPY a vetted local file.",
                )
            )
        elif op in ("ENV", "ARG"):
            keys = re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=", args) or args.split()[:1]
            for key in keys:
                if SECRET_NAME.search(key):
                    issues.append(
                        Issue(
                            "DKR004",
                            f"Secret-like value in {op}",
                            Severity.HIGH,
                            f,
                            line,
                            f"{op} {key}=...",
                            "Use BuildKit secrets (`RUN --mount=type=secret`) or inject at runtime. "
                            "ENV and ARG values persist in image history.",
                        )
                    )
        elif op == "RUN":
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", args):
                issues.append(
                    Issue(
                        "DKR005",
                        "Pipe-to-shell install",
                        Severity.HIGH,
                        f,
                        line,
                        args[:120],
                        "Download the script, verify its checksum or signature, then run it.",
                    )
                )
            if re.search(r"chmod\s+(-R\s+)?0?777\b", args):
                issues.append(
                    Issue(
                        "DKR008",
                        "World-writable permissions",
                        Severity.MEDIUM,
                        f,
                        line,
                        args[:120],
                        "Grant only what the runtime user needs, e.g. `chown app:app` and `chmod 750`.",
                    )
                )
            if re.search(r"(^|\s|&&\s*)sudo\s", args):
                issues.append(
                    Issue(
                        "DKR007",
                        "sudo used in build",
                        Severity.LOW,
                        f,
                        line,
                        args[:120],
                        "Build steps already run as root; drop sudo and switch USER after installs.",
                    )
                )
        elif op == "EXPOSE" and re.search(r"(^|\s)22(/tcp)?(\s|$)", args):
            issues.append(
                Issue(
                    "DKR009",
                    "SSH port exposed",
                    Severity.MEDIUM,
                    f,
                    line,
                    f"EXPOSE {args}",
                    "Do not run sshd in containers. Use `docker exec` or `kubectl exec` for access.",
                )
            )

    users = [(line, args.strip()) for line, op, args in final if op == "USER"]
    if not users:
        issues.append(
            Issue(
                "DKR001",
                "Container runs as root",
                Severity.HIGH,
                f,
                final[0][0] if final else 1,
                "no USER instruction in final stage",
                "Create an unprivileged user and add `USER app` (or a numeric UID) before CMD.",
            )
        )
    elif users[-1][1].split(":")[0] in ("root", "0"):
        issues.append(
            Issue(
                "DKR001",
                "Container runs as root",
                Severity.HIGH,
                f,
                users[-1][0],
                f"USER {users[-1][1]}",
                "Switch to an unprivileged user before CMD/ENTRYPOINT.",
            )
        )

    if not any(op == "HEALTHCHECK" for _, op, _ in final):
        issues.append(
            Issue(
                "DKR006",
                "No HEALTHCHECK",
                Severity.INFO,
                f,
                final[0][0] if final else 1,
                "no HEALTHCHECK instruction",
                "Add a HEALTHCHECK, or rely on orchestrator probes and ignore this rule.",
            )
        )
    return issues
