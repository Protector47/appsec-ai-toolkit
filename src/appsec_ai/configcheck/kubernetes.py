"""Kubernetes workload manifest rules (Pod Security Standards, restricted profile)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ..severity import Severity
from .base import Issue, looks_like_literal_secret
from .yamlnav import line_at, load_all_with_nodes

KIND = "kubernetes"
PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "BPF", "NET_RAW"}
CRITICAL_HOST_PATHS = {"", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock"}


def detect(path: Path, text: str) -> bool:
    if path.suffix.lower() not in (".yml", ".yaml"):
        return False
    return "apiVersion:" in text and "kind:" in text


def _pod_spec(doc: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str | int]]:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec, ["spec"]
    if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
        return (spec.get("template") or {}).get("spec"), ["spec", "template", "spec"]
    if kind == "CronJob":
        tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        return tpl.get("spec"), ["spec", "jobTemplate", "spec", "template", "spec"]
    return None, []


def check(path: Path, text: str) -> list[Issue]:
    f = str(path)
    issues: list[Issue] = []
    try:
        docs = load_all_with_nodes(text)
    except yaml.YAMLError as exc:
        return [
            Issue(
                "K8S000",
                "Manifest does not parse",
                Severity.INFO,
                f,
                1,
                str(exc).splitlines()[0],
                "Fix the YAML syntax, then re-run.",
            )
        ]

    for doc, node in docs:
        if not isinstance(doc, dict):
            continue
        spec, base = _pod_spec(doc)
        if not isinstance(spec, dict):
            continue
        name = f"{doc.get('kind')}/{(doc.get('metadata') or {}).get('name', '?')}"

        def add(rule, title, sev, p, evidence, fix, name=name, base=base, node=node):
            issues.append(Issue(rule, title, sev, f, line_at(node, base + p), f"{name}: {evidence}", fix, [PSS]))

        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(flag) is True:
                add(
                    "K8S006",
                    f"{flag} enabled",
                    Severity.HIGH,
                    [flag],
                    f"{flag}: true",
                    f"Remove `{flag}: true`. Host namespaces break the container boundary.",
                )

        pod_sc = spec.get("securityContext") or {}
        if spec.get("automountServiceAccountToken") is not False:
            add(
                "K8S010",
                "Service account token auto-mounted",
                Severity.LOW,
                [],
                "automountServiceAccountToken not false",
                "Set `automountServiceAccountToken: false` unless the pod calls the Kubernetes API.",
            )

        for i, vol in enumerate(spec.get("volumes") or []):
            host = (vol or {}).get("hostPath")
            if host:
                hp = str(host.get("path", ""))
                critical = hp.rstrip("/") in CRITICAL_HOST_PATHS
                add(
                    "K8S007",
                    "hostPath volume",
                    Severity.CRITICAL if critical else Severity.HIGH,
                    ["volumes", i, "hostPath"],
                    f"hostPath {hp or '/'}",
                    "Use a PersistentVolumeClaim, configMap, or emptyDir instead of mounting the node filesystem.",
                )

        containers = [("containers", c) for c in spec.get("containers") or []]
        containers += [("initContainers", c) for c in spec.get("initContainers") or []]
        counters: dict[str, int] = {}
        for group, c in containers:
            idx = counters.get(group, 0)
            counters[group] = idx + 1
            cp: list[str | int] = [group, idx]
            cname = c.get("name", f"#{idx}")
            sc = c.get("securityContext") or {}

            image = str(c.get("image", ""))
            tag = image.rsplit("/", 1)[-1]
            if "@sha256:" not in image and (":" not in tag or tag.endswith(":latest")):
                add(
                    "K8S009",
                    "Image not pinned",
                    Severity.MEDIUM,
                    [*cp, "image"],
                    f"{cname} image {image}",
                    "Pin a version tag and preferably a digest.",
                )
            if sc.get("privileged") is True:
                add(
                    "K8S001",
                    "Privileged container",
                    Severity.CRITICAL,
                    [*cp, "securityContext", "privileged"],
                    f"{cname} privileged: true",
                    "Remove `privileged: true`. Grant specific capabilities if truly needed.",
                )
            if sc.get("allowPrivilegeEscalation") is not False:
                add(
                    "K8S002",
                    "Privilege escalation allowed",
                    Severity.MEDIUM,
                    [*cp, "securityContext"],
                    f"{cname} allowPrivilegeEscalation not false",
                    "Set `allowPrivilegeEscalation: false`.",
                )
            run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
            if run_as_user == 0:
                add(
                    "K8S003",
                    "Container runs as UID 0",
                    Severity.HIGH,
                    [*cp, "securityContext", "runAsUser"],
                    f"{cname} runAsUser: 0",
                    "Run as a non-zero UID and set `runAsNonRoot: true`.",
                )
            elif sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot")) is not True:
                add(
                    "K8S003",
                    "runAsNonRoot not enforced",
                    Severity.MEDIUM,
                    [*cp, "securityContext"],
                    f"{cname} runAsNonRoot not true",
                    "Set `runAsNonRoot: true` on the pod or container securityContext.",
                )
            if sc.get("readOnlyRootFilesystem") is not True:
                add(
                    "K8S004",
                    "Writable root filesystem",
                    Severity.LOW,
                    [*cp, "securityContext"],
                    f"{cname} readOnlyRootFilesystem not true",
                    "Set `readOnlyRootFilesystem: true` and mount emptyDir for paths that need writes.",
                )
            caps = sc.get("capabilities") or {}
            added = {str(x).upper() for x in caps.get("add") or []} & DANGEROUS_CAPS
            if added:
                add(
                    "K8S005",
                    "Dangerous capability added",
                    Severity.HIGH,
                    [*cp, "securityContext", "capabilities", "add"],
                    f"{cname} adds {', '.join(sorted(added))}",
                    "Drop the capability. Restricted profile allows only NET_BIND_SERVICE.",
                )
            if "ALL" not in {str(x).upper() for x in caps.get("drop") or []}:
                add(
                    "K8S005",
                    "Capabilities not dropped",
                    Severity.LOW,
                    [*cp, "securityContext"],
                    f"{cname} does not drop ALL",
                    "Add `capabilities: {drop: [ALL]}`.",
                )
            seccomp = (sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")
            if seccomp not in ("RuntimeDefault", "Localhost"):
                add(
                    "K8S012",
                    "No seccomp profile",
                    Severity.LOW,
                    [*cp],
                    f"{cname} seccompProfile not set",
                    "Set `seccompProfile: {type: RuntimeDefault}` on the pod securityContext.",
                )
            limits = (c.get("resources") or {}).get("limits") or {}
            if not limits.get("memory") or not limits.get("cpu"):
                add(
                    "K8S008",
                    "Missing resource limits",
                    Severity.LOW,
                    [*cp],
                    f"{cname} has no cpu/memory limits",
                    "Set `resources.limits` so one pod cannot starve the node.",
                )
            for j, env in enumerate(c.get("env") or []):
                if "value" in (env or {}) and looks_like_literal_secret(str(env.get("name", "")), env.get("value")):
                    add(
                        "K8S011",
                        "Secret in plain env value",
                        Severity.HIGH,
                        [*cp, "env", j, "value"],
                        f"{cname} env {env.get('name')}",
                        "Use `valueFrom.secretKeyRef` or a mounted secret.",
                    )
    return issues
