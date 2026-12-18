from typing import Any

from k8s_audit.analyzer import audit
from k8s_audit.parser import Workload


def workload(spec: dict[str, Any], name: str = "web", kind: str = "Deployment") -> Workload:
    return Workload(
        source="k8s.json",
        line=1,
        kind=kind,
        namespace="prod",
        name=name,
        pod_spec=spec,
    )


def hardened_spec() -> dict[str, Any]:
    return {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [
            {
                "name": "app",
                "image": "ghcr.io/example/app@sha256:" + "a" * 64,
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "env": [
                    {
                        "name": "DB_PASSWORD",
                        "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}},
                    }
                ],
            }
        ],
    }


def test_hardened_workload_has_no_findings() -> None:
    result = audit([workload(hardened_spec())])
    assert result["findings"] == []
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}
    assert result["summary"]["workloads"] == 1


def test_detects_pod_and_container_risks() -> None:
    spec = {
        "hostNetwork": True,
        "hostPID": True,
        "volumes": [
            {"name": "host-root", "hostPath": {"path": "/"}},
            {"name": "empty", "emptyDir": {}},
        ],
        "containers": [
            {
                "name": "app",
                "image": "nginx:latest",
                "securityContext": {
                    "privileged": True,
                    "capabilities": {"add": ["SYS_ADMIN", "NET_RAW", "CHOWN"]},
                },
                "env": [
                    {"name": "API_TOKEN", "value": "plain-secret"},
                    {"name": "NORMAL", "value": "ok"},
                ],
            },
            {
                "name": "worker",
                "image": "registry.example:5000/team/worker",
                "securityContext": {
                    "runAsUser": 0,
                    "runAsNonRoot": False,
                    "allowPrivilegeEscalation": False,
                },
                "resources": {"limits": {"cpu": "1"}},
            },
        ],
        "initContainers": [
            {
                "name": "init",
                "image": "busybox:1.36",
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "runAsNonRoot": True,
                },
            }
        ],
    }
    result = audit([workload(spec)])
    rules = [item["rule"] for item in result["findings"]]
    assert rules.count("host_namespace") == 2
    assert rules.count("host_path_mount") == 1
    assert rules.count("privileged_container") == 1
    assert rules.count("dangerous_capability") == 1
    assert rules.count("privilege_escalation_allowed") == 1
    assert rules.count("runs_as_root") == 1
    assert rules.count("mutable_image") == 2
    assert rules.count("secret_in_env") == 1
    assert rules.count("missing_resource_limits") == 3
    assert rules.count("service_account_token") == 1
    assert result["findings"][0]["severity"] == "high"
    assert any("NET_RAW, SYS_ADMIN" in item["message"] for item in result["findings"])
    high_only = audit([workload(spec)], min_severity="high")
    assert all(item["severity"] == "high" for item in high_only["findings"])
    assert high_only["summary"]["by_severity"]["medium"] == 0


def test_image_tag_rules() -> None:
    spec = {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [
            {
                "name": "no-tag",
                "image": "nginx",
                "securityContext": {"allowPrivilegeEscalation": False},
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            },
            {
                "name": "missing",
                "securityContext": {"allowPrivilegeEscalation": False},
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            },
            {
                "name": "pinned",
                "image": "nginx:1.25",
                "securityContext": {"allowPrivilegeEscalation": False},
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            },
            {
                "name": "registry",
                "image": "registry.example:5000/team/app:1.2",
                "securityContext": {"allowPrivilegeEscalation": False},
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            },
        ],
    }
    result = audit([workload(spec)])
    mutables = [item for item in result["findings"] if item["rule"] == "mutable_image"]
    assert sorted(item["container"] for item in mutables) == ["missing", "no-tag"]


def test_pod_run_as_user_zero_applies_to_containers() -> None:
    spec = {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsUser": 0},
        "containers": [
            {
                "name": "app",
                "image": "nginx@sha256:" + "b" * 64,
                "securityContext": {"allowPrivilegeEscalation": False},
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            }
        ],
    }
    result = audit([workload(spec)])
    root = [item for item in result["findings"] if item["rule"] == "runs_as_root"]
    assert len(root) == 1
    assert root[0]["container"] == "app"
