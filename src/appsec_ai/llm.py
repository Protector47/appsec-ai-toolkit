"""Pluggable LLM providers.

Every tool works without an LLM. When a provider is configured, the tool sends
the user's own input (after redaction) to that provider and merges the answer
into its deterministic result. Nothing here talks to anything except the LLM
endpoint the user configured.

Configuration (environment variables):

    APPSEC_AI_PROVIDER   none | openai | anthropic | ollama   (default: none)
    APPSEC_AI_MODEL      model name, provider specific
    APPSEC_AI_API_KEY    API key (falls back to OPENAI_API_KEY / ANTHROPIC_API_KEY)
    APPSEC_AI_BASE_URL   override the endpoint, e.g. an internal gateway
    APPSEC_AI_TIMEOUT    request timeout in seconds (default: 60)
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .redact import redact

Transport = Callable[[str, Mapping[str, str], bytes, float], bytes]


class LLMError(RuntimeError):
    """Raised when a provider call fails or returns something unusable."""


def _urllib_transport(url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> bytes:
    if not url.startswith(("https://", "http://")):
        raise LLMError(f"refusing non-http endpoint: {url}")
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read()


@dataclass
class LLMClient:
    """Base class. `NullLLM` is the offline default."""

    model: str = ""
    name: str = "none"

    @property
    def enabled(self) -> bool:
        return False

    def complete(self, system: str, prompt: str) -> str:
        raise LLMError("no LLM provider configured")

    def complete_json(self, system: str, prompt: str) -> Any:
        """Ask for JSON and parse it, tolerating code fences around the answer."""
        text = self.complete(system + "\nRespond with JSON only. No prose.", prompt)
        return parse_json_answer(text)


class NullLLM(LLMClient):
    pass


@dataclass
class HTTPLLM(LLMClient):
    api_key: str = ""
    base_url: str = ""
    timeout: float = 60.0
    transport: Transport = field(default=_urllib_transport, repr=False)
    redact_input: bool = True

    @property
    def enabled(self) -> bool:
        return True

    def _post(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", **headers}
        try:
            raw = self.transport(url, headers, json.dumps(payload).encode(), self.timeout)
            return json.loads(raw)
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"{self.name} request failed: {exc}") from exc

    def _clean(self, prompt: str) -> str:
        return redact(prompt) if self.redact_input else prompt


@dataclass
class OpenAICompatibleLLM(HTTPLLM):
    name: str = "openai"
    model: str = "gpt-4o-mini"
    base_url: str = "https://api.openai.com/v1"

    def complete(self, system: str, prompt: str) -> str:
        data = self._post(
            self.base_url.rstrip("/") + "/chat/completions",
            {"Authorization": f"Bearer {self.api_key}"},
            {
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": self._clean(prompt)},
                ],
            },
        )
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("unexpected response shape from OpenAI-compatible API") from exc


@dataclass
class AnthropicLLM(HTTPLLM):
    name: str = "anthropic"
    model: str = "claude-3-5-haiku-latest"
    base_url: str = "https://api.anthropic.com/v1"

    def complete(self, system: str, prompt: str) -> str:
        data = self._post(
            self.base_url.rstrip("/") + "/messages",
            {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
            {
                "model": self.model,
                "max_tokens": 4096,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": self._clean(prompt)}],
            },
        )
        try:
            return "".join(part.get("text", "") for part in data["content"])
        except (KeyError, TypeError) as exc:
            raise LLMError("unexpected response shape from Anthropic API") from exc


@dataclass
class OllamaLLM(HTTPLLM):
    """Local model via Ollama. Keeps data on your machine."""

    name: str = "ollama"
    model: str = "llama3.1"
    base_url: str = "http://localhost:11434"
    redact_input: bool = False

    def complete(self, system: str, prompt: str) -> str:
        data = self._post(
            self.base_url.rstrip("/") + "/api/chat",
            {},
            {
                "model": self.model,
                "stream": False,
                "options": {"temperature": 0},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": self._clean(prompt)},
                ],
            },
        )
        try:
            return data["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise LLMError("unexpected response shape from Ollama") from exc


_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.M)


def parse_json_answer(text: str) -> Any:
    cleaned = _FENCE.sub("", text.strip()).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        start = min((i for i in (cleaned.find("{"), cleaned.find("[")) if i >= 0), default=-1)
        if start >= 0:
            end = max(cleaned.rfind("}"), cleaned.rfind("]"))
            try:
                return json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                pass
    raise LLMError("model did not return valid JSON")


def get_client(provider: str | None = None, env: Mapping[str, str] | None = None) -> LLMClient:
    """Build a client from explicit provider name or environment."""
    env = os.environ if env is None else env
    provider = (provider or env.get("APPSEC_AI_PROVIDER") or "none").strip().lower()
    model = env.get("APPSEC_AI_MODEL", "")
    base_url = env.get("APPSEC_AI_BASE_URL", "")
    timeout = float(env.get("APPSEC_AI_TIMEOUT", "60"))
    if provider in ("", "none", "off", "offline"):
        return NullLLM()
    if provider == "openai":
        key = env.get("APPSEC_AI_API_KEY") or env.get("OPENAI_API_KEY", "")
        if not key:
            raise LLMError("APPSEC_AI_API_KEY or OPENAI_API_KEY is required for provider 'openai'")
        client: HTTPLLM = OpenAICompatibleLLM(api_key=key, timeout=timeout)
    elif provider == "anthropic":
        key = env.get("APPSEC_AI_API_KEY") or env.get("ANTHROPIC_API_KEY", "")
        if not key:
            raise LLMError("APPSEC_AI_API_KEY or ANTHROPIC_API_KEY is required for provider 'anthropic'")
        client = AnthropicLLM(api_key=key, timeout=timeout)
    elif provider == "ollama":
        client = OllamaLLM(timeout=timeout)
    else:
        raise LLMError(f"unknown provider: {provider}")
    if model:
        client.model = model
    if base_url:
        client.base_url = base_url
    return client
