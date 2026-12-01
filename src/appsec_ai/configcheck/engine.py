"""Detect file types and run the matching rule set."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from types import ModuleType

from ..severity import Severity
from . import compose, dockerfile, iam, kubernetes, nginx, sshd
from .base import Issue

# Order matters: the first checker whose detect() matches wins.
CHECKERS: dict[str, ModuleType] = {m.KIND: m for m in (dockerfile, sshd, kubernetes, compose, iam, nginx)}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}
MAX_BYTES = 2_000_000


def detect_kind(path: Path, text: str) -> str | None:
    for kind, mod in CHECKERS.items():
        if mod.detect(path, text):
            return kind
    return None


def check_file(path: Path, kind: str | None = None) -> tuple[str | None, list[Issue]]:
    if path.stat().st_size > MAX_BYTES:
        return None, []
    text = path.read_text(encoding="utf-8", errors="replace")
    kind = kind or detect_kind(path, text)
    if kind is None:
        return None, []
    if kind not in CHECKERS:
        raise ValueError(f"unknown kind {kind!r}; choose from {', '.join(CHECKERS)}")
    return kind, CHECKERS[kind].check(path, text)


def _walk(paths: Iterable[Path]) -> Iterable[Path]:
    for p in paths:
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not (set(child.relative_to(p).parts[:-1]) & SKIP_DIRS):
                    yield child
        elif p.is_file():
            yield p
        else:
            raise FileNotFoundError(str(p))


def check_paths(
    paths: Iterable[Path],
    kind: str | None = None,
    min_severity: Severity = Severity.INFO,
    ignore: Iterable[str] = (),
) -> tuple[list[Issue], dict[str, str]]:
    """Return (issues, {file: detected kind}) for every recognised file."""
    ignored = {i.upper() for i in ignore}
    issues: list[Issue] = []
    scanned: dict[str, str] = {}
    for path in _walk(paths):
        detected, found = check_file(path, kind)
        if detected:
            scanned[str(path)] = detected
        issues.extend(i for i in found if i.severity >= min_severity and i.rule_id not in ignored)
    issues.sort(key=lambda i: (-i.severity, i.file, i.line, i.rule_id))
    return issues, scanned
