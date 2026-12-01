from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from appsec_ai.llm import LLMClient, LLMError

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """Any attempt to open a network connection fails the test."""

    def guard(*args, **kwargs):
        raise AssertionError("tests must not touch the network")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    for var in ("APPSEC_AI_PROVIDER", "APPSEC_AI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)


class FakeLLM(LLMClient):
    """Returns canned answers and records prompts."""

    def __init__(self, answers: list[Any] | None = None, error: str | None = None):
        super().__init__(model="fake", name="fake")
        self.answers = list(answers or [])
        self.error = error
        self.calls: list[tuple[str, str]] = []

    @property
    def enabled(self) -> bool:
        return True

    def complete(self, system: str, prompt: str) -> str:
        self.calls.append((system, prompt))
        if self.error:
            raise LLMError(self.error)
        answer = self.answers.pop(0) if self.answers else ""
        return answer if isinstance(answer, str) else json.dumps(answer)


@pytest.fixture
def examples() -> Path:
    return EXAMPLES
