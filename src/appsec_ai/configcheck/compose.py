"""docker compose file rules."""

from __future__ import annotations

from pathlib import Path

import yaml

from ..severity import Severity
from .base import Issue, looks_like_literal_secret
from .kubernetes import DANGEROUS_CAPS
from .yamlnav import line_at, load_all_with_nodes

KIND = "compose"
DATA_PORTS = {
    "5432": "PostgreSQL",
    "3306": "MySQL",
    "6379": "Redis",
    "27017": "MongoDB",
    "9200": "Elasticsearch",
    "11211": "Memcached",
    "5672": "RabbitMQ",
    "2375": "Docker API",
}


def detect(path: Path, text: str) -> bool:
    name = path.name.lower()
    if path.suffix.lower() not in (".yml", ".yaml"):
        return False
    return ("compose" in name) or ("services:" in text and "apiVersion:" not in text)


def _env_items(env: object) -> list[tuple[str, object]]:
    if isinstance(env, dict):
        return [(str(k), v) for k, v in env.items()]
    items = []
    for entry in env or []:
        key, _, value = str(entry).partition("=")
        items.append((key, value if _ else None))
    return items


def check(path: Path, text: str) -> list[Issue]:
    f = str(path)
    issues: list[Issue] = []
    try:
        docs = load_all_with_nodes(text)
    except yaml.YAMLError as exc:
        return [
            Issue(
                "CMP000",
                "Compose file does not parse",
                Severity.INFO,
                f,
                1,
                str(exc).splitlines()[0],
                "Fix the YAML syntax, then re-run.",
            )
        ]
    for doc, node in docs:
        services = (doc or {}).get("services") if isinstance(doc, dict) else None
        if not isinstance(services, dict):
            continue
        for name, svc in services.items():
            svc = svc or {}

            def add(rule, title, sev, p, evidence, fix, name=name, node=node):
                line = line_at(node, ["services", name, *p])
                issues.append(Issue(rule, title, sev, f, line, f"service {name}: {evidence}", fix))

            if svc.get("privileged") is True:
                add(
                    "CMP001",
                    "Privileged service",
                    Severity.CRITICAL,
                    ["privileged"],
                    "privileged: true",
                    "Remove `privileged: true` and add only the capabilities you need.",
                )
            for i, vol in enumerate(svc.get("volumes") or []):
                src = vol.get("source", "") if isinstance(vol, dict) else str(vol).split(":")[0]
                if "docker.sock" in str(src):
                    add(
                        "CMP002",
                        "Docker socket mounted",
                        Severity.CRITICAL,
                        ["volumes", i],
                        str(src),
                        "Do not mount the Docker socket. It is root on the host. "
                        "Use a socket proxy with a strict allowlist.",
                    )
            if str(svc.get("network_mode", "")) == "host":
                add(
                    "CMP003",
                    "Host network mode",
                    Severity.HIGH,
                    ["network_mode"],
                    "network_mode: host",
                    "Use a bridge network and publish only the ports you need.",
                )
            for i, port in enumerate(svc.get("ports") or []):
                spec = (
                    str(port.get("published", "")) + ":" + str(port.get("target", ""))
                    if isinstance(port, dict)
                    else str(port)
                )
                parts = spec.split(":")
                bound_local = len(parts) == 3 and parts[0] in ("127.0.0.1", "localhost", "::1")
                target = parts[-1].split("/")[0]
                if target in DATA_PORTS and not bound_local:
                    add(
                        "CMP004",
                        f"{DATA_PORTS[target]} port published on all interfaces",
                        Severity.MEDIUM,
                        ["ports", i],
                        spec,
                        f"Bind to loopback (`127.0.0.1:{target}:{target}`) or drop the port mapping.",
                    )
            for key, value in _env_items(svc.get("environment")):
                if value is not None and looks_like_literal_secret(key, value):
                    add(
                        "CMP005",
                        "Secret in plain environment value",
                        Severity.HIGH,
                        ["environment"],
                        key,
                        "Use compose `secrets:` or an env file kept out of version control.",
                    )
            image = str(svc.get("image", ""))
            if image and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    add("CMP006", "Image not pinned", Severity.MEDIUM, ["image"], image, "Pin a version tag or digest.")
            caps = {str(c).upper() for c in svc.get("cap_add") or []} & DANGEROUS_CAPS
            if caps:
                add(
                    "CMP007",
                    "Dangerous capability added",
                    Severity.HIGH,
                    ["cap_add"],
                    ", ".join(sorted(caps)),
                    "Remove the capability, or isolate the service on its own host.",
                )
    return issues
