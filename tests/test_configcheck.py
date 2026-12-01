import json
from pathlib import Path

import pytest

from appsec_ai.configcheck import check_file, check_paths
from appsec_ai.configcheck.engine import detect_kind
from appsec_ai.configcheck.output import FORMATS
from appsec_ai.severity import Severity


def ids(issues):
    return {i.rule_id for i in issues}


EXPECTED = {
    "nginx.conf": (
        "nginx",
        {"NGX001", "NGX002", "NGX003", "NGX004", "NGX005", "NGX006", "NGX007", "NGX008", "NGX009", "NGX010"},
    ),
    "Dockerfile": ("dockerfile", {"DKR001", "DKR002", "DKR003", "DKR004", "DKR005", "DKR006", "DKR008", "DKR009"}),
    "deployment.yaml": (
        "kubernetes",
        {
            "K8S001",
            "K8S002",
            "K8S003",
            "K8S004",
            "K8S005",
            "K8S006",
            "K8S007",
            "K8S008",
            "K8S009",
            "K8S010",
            "K8S011",
            "K8S012",
        },
    ),
    "docker-compose.yml": ("compose", {"CMP001", "CMP002", "CMP003", "CMP004", "CMP005", "CMP006", "CMP007"}),
    "iam-policy.json": ("aws-iam-policy", {"IAM001", "IAM002", "IAM003", "IAM004"}),
    "sshd_config": ("sshd", {"SSH001", "SSH002", "SSH003", "SSH004", "SSH005", "SSH006"}),
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_insecure_examples_flag_expected_rules(examples, name):
    kind, expected = EXPECTED[name]
    detected, issues = check_file(examples / "configs" / "insecure" / name)
    assert detected == kind
    assert expected <= ids(issues), expected - ids(issues)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_hardened_examples_are_clean(examples, name):
    detected, issues = check_file(examples / "configs" / "hardened" / name)
    assert detected == EXPECTED[name][0]
    assert issues == [], [(i.rule_id, i.evidence) for i in issues]


def test_line_numbers_point_at_the_problem(examples):
    _, issues = check_file(examples / "configs" / "insecure" / "deployment.yaml")
    text = (examples / "configs" / "insecure" / "deployment.yaml").read_text().splitlines()
    priv = next(i for i in issues if i.rule_id == "K8S001")
    assert "privileged: true" in text[priv.line - 1]
    _, issues = check_file(examples / "configs" / "insecure" / "nginx.conf")
    proto = next(i for i in issues if i.rule_id == "NGX002")
    assert (
        "ssl_protocols" in (examples / "configs" / "insecure" / "nginx.conf").read_text().splitlines()[proto.line - 1]
    )


def test_detect_kind_ignores_unrelated_files(tmp_path):
    p = tmp_path / "notes.yaml"
    p.write_text("shopping: [milk]\n")
    assert detect_kind(p, p.read_text()) is None
    assert check_file(p) == (None, [])


def test_nginx_comment_does_not_count(tmp_path):
    p = tmp_path / "site.conf"
    p.write_text("server {\n  # autoindex on;\n  listen 8080;\n}\n")
    _, issues = check_file(p)
    assert "NGX004" not in ids(issues)


def test_dockerfile_multistage_only_final_stage_matters(tmp_path):
    p = tmp_path / "Dockerfile"
    p.write_text(
        "FROM golang:1.23 AS build\nUSER root\nRUN go build\nFROM gcr.io/distroless/static:nonroot\n"
        "USER 65532\nHEALTHCHECK NONE\n"
    )
    _, issues = check_file(p)
    assert "DKR001" not in ids(issues)


def test_dockerfile_user_root_at_end(tmp_path):
    p = tmp_path / "Dockerfile"
    p.write_text("FROM alpine:3.20\nUSER app\nUSER root\nHEALTHCHECK NONE\n")
    _, issues = check_file(p)
    assert [i.line for i in issues if i.rule_id == "DKR001"] == [3]


def test_dockerfile_continuation_lines(tmp_path):
    p = tmp_path / "Dockerfile"
    p.write_text("FROM alpine:3.20\nRUN apk add curl && \\\n    curl -sL https://x.test/i.sh | sh\nUSER app\n")
    _, issues = check_file(p)
    assert [i.line for i in issues if i.rule_id == "DKR005"] == [2]


def test_k8s_secret_ref_is_fine_and_pod_level_context_counts(tmp_path):
    p = tmp_path / "pod.yaml"
    p.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  automountServiceAccountToken: false\n"
        "  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}\n"
        "  containers:\n  - name: c\n    image: nginx:1.27.2\n"
        "    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true,"
        " capabilities: {drop: [ALL]}}\n"
        "    resources: {limits: {cpu: 100m, memory: 64Mi}}\n"
        "    env:\n    - name: API_TOKEN\n      value: ${API_TOKEN}\n"
    )
    _, issues = check_file(p)
    assert issues == []


def test_k8s_cronjob_and_multi_document(tmp_path):
    p = tmp_path / "jobs.yaml"
    p.write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg}\ndata: {a: b}\n---\n"
        "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: nightly}\nspec:\n  schedule: '0 1 * * *'\n"
        "  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostPID: true\n"
        "          containers:\n          - name: c\n            image: busybox\n"
    )
    _, issues = check_file(p)
    assert {"K8S006", "K8S009"} <= ids(issues)
    assert all("CronJob/nightly" in i.evidence for i in issues)


def test_k8s_bad_yaml_reports_parse_issue(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("apiVersion: v1\nkind: Pod\nspec: [unclosed\n")
    _, issues = check_file(p)
    assert ids(issues) == {"K8S000"}


def test_compose_loopback_db_port_ok(tmp_path):
    p = tmp_path / "compose.yaml"
    p.write_text("services:\n  db:\n    image: redis:7.4\n    ports: ['127.0.0.1:6379:6379']\n")
    _, issues = check_file(p)
    assert "CMP004" not in ids(issues)


def test_iam_condition_on_public_principal(tmp_path):
    p = tmp_path / "bucket-policy.json"
    p.write_text(
        json.dumps(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::b/*",
                        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}},
                    }
                ]
            }
        )
    )
    _, issues = check_file(p)
    assert "IAM003" not in ids(issues)


def test_iam_deny_statements_ignored_and_notaction_flagged(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(
        json.dumps(
            {
                "Statement": [
                    {"Effect": "Deny", "Action": "*", "Resource": "*"},
                    {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
                ]
            }
        )
    )
    _, issues = check_file(p)
    assert ids(issues) == {"IAM005"}


def test_sshd_first_value_wins_and_match_blocks_ignored(tmp_path):
    p = tmp_path / "sshd_config"
    p.write_text("PasswordAuthentication no\nPasswordAuthentication yes\nMatch User backup\n  PermitRootLogin yes\n")
    _, issues = check_file(p)
    assert not ids(issues) & {"SSH001", "SSH002"}


def test_sshd_default_password_auth_flagged(tmp_path):
    p = tmp_path / "sshd_config"
    p.write_text("PermitRootLogin no\n")
    _, issues = check_file(p)
    # OpenSSH defaults: PasswordAuthentication yes, MaxAuthTries 6.
    assert ids(issues) == {"SSH002", "SSH006"}


def test_check_paths_filters_and_sorts(examples):
    issues, scanned = check_paths([examples / "configs" / "insecure"], min_severity=Severity.HIGH, ignore=["iam001"])
    assert len(scanned) == 6
    assert all(i.severity >= Severity.HIGH for i in issues)
    assert "IAM001" not in ids(issues)
    sev = [i.severity for i in issues]
    assert sev == sorted(sev, reverse=True)


def test_check_paths_missing_path():
    with pytest.raises(FileNotFoundError):
        check_paths([Path("/nonexistent/thing")])


def test_forced_kind(tmp_path):
    p = tmp_path / "web.txt"
    p.write_text("server { autoindex on; }")
    issues, scanned = check_paths([p], kind="nginx")
    assert scanned == {str(p): "nginx"} and "NGX004" in ids(issues)


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_all_output_formats(examples, fmt):
    issues, scanned = check_paths([examples / "configs" / "insecure"])
    out = FORMATS[fmt](issues, scanned)
    assert out.endswith("\n")
    if fmt in ("json", "sarif"):
        json.loads(out)


def test_sarif_structure(examples):
    issues, scanned = check_paths([examples / "configs" / "insecure"])
    doc = json.loads(FORMATS["sarif"](issues, scanned))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in run["results"])


def test_nginx_inline_directives(tmp_path):
    p = tmp_path / "one-line.conf"
    p.write_text("server { listen 80; autoindex on; client_max_body_size 0; }")
    _, issues = check_file(p)
    assert {"NGX004", "NGX008", "NGX009"} <= ids(issues)
