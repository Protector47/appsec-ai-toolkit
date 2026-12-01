import json

import pytest

from appsec_ai.llm import (
    AnthropicLLM,
    LLMError,
    NullLLM,
    OllamaLLM,
    OpenAICompatibleLLM,
    get_client,
    parse_json_answer,
)
from appsec_ai.redact import redact
from appsec_ai.severity import Severity


class Recorder:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def __call__(self, url, headers, body, timeout):
        self.requests.append((url, dict(headers), json.loads(body), timeout))
        return json.dumps(self.response).encode()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ERROR", Severity.HIGH),
        ("warning", Severity.MEDIUM),
        ("Moderate", Severity.MEDIUM),
        ("critical", Severity.CRITICAL),
        ("note", Severity.INFO),
        ("unknown", Severity.INFO),
    ],
)
def test_severity_aliases(raw, expected):
    assert Severity.parse(raw) is expected


def test_severity_bad_value():
    with pytest.raises(ValueError):
        Severity.parse("spicy")
    assert Severity.parse("spicy", Severity.LOW) is Severity.LOW


@pytest.mark.parametrize(
    ("score", "sev"),
    [(9.0, Severity.CRITICAL), (7.0, Severity.HIGH), (6.9, Severity.MEDIUM), (0.1, Severity.LOW), (0.0, Severity.INFO)],
)
def test_severity_from_cvss(score, sev):
    assert Severity.from_cvss(score) is sev


def test_redact_common_secrets():
    text = (
        "key AKIAABCDEFGHIJKLMNOP and ghp_" + "a" * 36 + " password=hunter2hunter "
        "token: 'abcd1234efgh' jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlc2ln"
    )
    out = redact(text)
    assert "AKIAABCDEFGHIJKLMNOP" not in out
    assert "ghp_" not in out
    assert "hunter2hunter" not in out
    assert "abcd1234efgh" not in out
    assert "eyJhbGci" not in out
    assert "password=[REDACTED]" in out


def test_redact_private_key_block():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    assert redact(f"x {pem} y") == "x [REDACTED:private-key] y"


def test_get_client_defaults_to_offline():
    assert isinstance(get_client(env={}), NullLLM)
    assert not get_client(env={}).enabled
    with pytest.raises(LLMError):
        NullLLM().complete("s", "p")


def test_get_client_requires_key():
    with pytest.raises(LLMError):
        get_client("openai", env={})
    with pytest.raises(LLMError):
        get_client("anthropic", env={})
    with pytest.raises(LLMError):
        get_client("bogus", env={})


def test_get_client_env_overrides():
    c = get_client(
        env={
            "APPSEC_AI_PROVIDER": "openai",
            "OPENAI_API_KEY": "k",
            "APPSEC_AI_MODEL": "m",
            "APPSEC_AI_BASE_URL": "https://gw.internal/v1",
            "APPSEC_AI_TIMEOUT": "5",
        }
    )
    assert isinstance(c, OpenAICompatibleLLM)
    assert (c.model, c.base_url, c.timeout, c.api_key) == ("m", "https://gw.internal/v1", 5.0, "k")
    assert isinstance(get_client("ollama", env={}), OllamaLLM)


def test_openai_request_shape_and_redaction():
    rec = Recorder({"choices": [{"message": {"content": "ok"}}]})
    c = OpenAICompatibleLLM(api_key="k", transport=rec)
    assert c.complete("sys", "my key is AKIAABCDEFGHIJKLMNOP") == "ok"
    url, headers, body, _ = rec.requests[0]
    assert url == "https://api.openai.com/v1/chat/completions"
    assert headers["Authorization"] == "Bearer k"
    assert body["temperature"] == 0
    assert "AKIA" not in body["messages"][1]["content"]


def test_anthropic_request_shape():
    rec = Recorder({"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]})
    c = AnthropicLLM(api_key="k", transport=rec)
    assert c.complete("sys", "hi") == "ab"
    url, headers, body, _ = rec.requests[0]
    assert url.endswith("/messages")
    assert headers["x-api-key"] == "k"
    assert body["system"] == "sys"


def test_ollama_request_shape_keeps_input_local():
    rec = Recorder({"message": {"content": "local"}})
    c = OllamaLLM(transport=rec)
    assert c.complete("sys", "AKIAABCDEFGHIJKLMNOP") == "local"
    url, _, body, _ = rec.requests[0]
    assert url == "http://localhost:11434/api/chat"
    assert body["stream"] is False


def test_bad_response_shape_raises():
    c = OpenAICompatibleLLM(api_key="k", transport=Recorder({"nope": 1}))
    with pytest.raises(LLMError):
        c.complete("s", "p")


def test_transport_failure_wrapped():
    def boom(*a):
        raise OSError("down")

    with pytest.raises(LLMError, match="down"):
        OpenAICompatibleLLM(api_key="k", transport=boom).complete("s", "p")


def test_default_transport_refuses_non_http():
    c = OpenAICompatibleLLM(api_key="k", base_url="file:///etc")
    with pytest.raises(LLMError, match="non-http"):
        c.complete("s", "p")


@pytest.mark.parametrize("text", ['{"a": 1}', '```json\n{"a": 1}\n```', 'Sure, here it is: {"a": 1} hope it helps'])
def test_parse_json_answer(text):
    assert parse_json_answer(text) == {"a": 1}


def test_parse_json_answer_rejects_prose():
    with pytest.raises(LLMError):
        parse_json_answer("no json here")


def test_complete_json_via_fake_transport():
    rec = Recorder({"choices": [{"message": {"content": "```json\n[1, 2]\n```"}}]})
    assert OpenAICompatibleLLM(api_key="k", transport=rec).complete_json("s", "p") == [1, 2]
    assert "JSON only" in rec.requests[0][2]["messages"][0]["content"]
