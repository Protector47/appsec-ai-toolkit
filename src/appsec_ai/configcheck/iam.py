"""AWS IAM and resource policy (JSON) rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..severity import Severity
from .base import Issue

KIND = "aws-iam-policy"
REF = "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"


def detect(path: Path, text: str) -> bool:
    if path.suffix.lower() != ".json":
        return False
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return False
    return isinstance(data, dict) and "Statement" in data


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _line(text: str, sid: str | None, index: int) -> int:
    if sid:
        pos = text.find(f'"{sid}"')
        if pos >= 0:
            return text.count("\n", 0, pos) + 1
    # Fall back to the n-th statement object.
    pos = text.find('"Statement"')
    for _ in range(index + 1):
        pos = text.find("{", pos + 1)
    return text.count("\n", 0, max(pos, 0)) + 1


def check(path: Path, text: str) -> list[Issue]:
    f = str(path)
    data = json.loads(text)
    issues: list[Issue] = []
    for i, st in enumerate(_as_list(data.get("Statement"))):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        sid = st.get("Sid")
        label = sid or f"Statement[{i}]"
        line = _line(text, sid, i)
        actions = [str(a) for a in _as_list(st.get("Action"))]
        resources = [str(r) for r in _as_list(st.get("Resource"))]
        principal = st.get("Principal")
        has_condition = bool(st.get("Condition"))

        if "*" in actions and "*" in resources:
            issues.append(
                Issue(
                    "IAM001",
                    "Full admin: Action * on Resource *",
                    Severity.CRITICAL,
                    f,
                    line,
                    label,
                    "Replace with the specific actions and resource ARNs the workload uses. "
                    "IAM Access Analyzer can generate a policy from CloudTrail activity.",
                    [REF],
                )
            )
        else:
            wild = sorted(a for a in actions if a.endswith(":*") or a == "*")
            if wild:
                issues.append(
                    Issue(
                        "IAM002",
                        "Service-wide wildcard action",
                        Severity.HIGH,
                        f,
                        line,
                        f"{label}: {', '.join(wild)}",
                        "List the specific actions needed.",
                        [REF],
                    )
                )
        if st.get("NotAction") is not None:
            issues.append(
                Issue(
                    "IAM005",
                    "Allow with NotAction",
                    Severity.MEDIUM,
                    f,
                    line,
                    label,
                    "Allow + NotAction grants everything not listed, including future actions. "
                    "Use an explicit Action list.",
                    [REF],
                )
            )
        principals = []
        if principal == "*":
            principals = ["*"]
        elif isinstance(principal, dict):
            principals = [str(p) for v in principal.values() for p in _as_list(v)]
        if "*" in principals and not has_condition:
            issues.append(
                Issue(
                    "IAM003",
                    "Public principal without condition",
                    Severity.CRITICAL,
                    f,
                    line,
                    label,
                    "Restrict Principal to specific accounts or add a Condition such as "
                    "aws:SourceArn, aws:SourceAccount, or aws:PrincipalOrgID.",
                    [REF],
                )
            )
        if any(a.lower() in ("iam:passrole", "iam:*") for a in actions) and "*" in resources:
            issues.append(
                Issue(
                    "IAM004",
                    "iam:PassRole on any role",
                    Severity.HIGH,
                    f,
                    line,
                    label,
                    "Scope PassRole to specific role ARNs and add an iam:PassedToService condition.",
                    [REF],
                )
            )
        if (
            not has_condition
            and any(a.lower().startswith(("kms:decrypt", "secretsmanager:getsecretvalue")) for a in actions)
            and "*" in resources
        ):
            issues.append(
                Issue(
                    "IAM006",
                    "Secret or key read on any resource",
                    Severity.HIGH,
                    f,
                    line,
                    label,
                    "Scope kms:Decrypt and secretsmanager:GetSecretValue to specific ARNs.",
                    [REF],
                )
            )
    return issues
