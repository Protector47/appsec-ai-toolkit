"""Core types for the config hardening checker."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ..severity import Severity

SECRET_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)")


@dataclass
class Issue:
    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int
    evidence: str
    fix: str
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label
        return data


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def looks_like_literal_secret(name: str, value: object) -> bool:
    """True when a variable named like a secret carries an inline literal value."""
    if not isinstance(value, str | int) or isinstance(value, bool):
        return False
    value = str(value).strip()
    if not SECRET_NAME.search(name) or len(value) < 4:
        return False
    # References to secret stores or variables are fine.
    return not (value.startswith(("${", "$(", "{{", "/run/secrets/", "arn:aws:secretsmanager")) or value == "")
