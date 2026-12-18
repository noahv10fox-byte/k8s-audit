import json
from pathlib import Path
from typing import Any

from k8s_audit.analyzer import audit
from k8s_audit.cli import main
from k8s_audit.parser import Workload, parse_text


def workload(spec: dict[str, Any], name: str = "web") -> Workload:
    return Workload("k8s.json", 1, "Deployment", "prod", name, spec)


def test_pod_list_flattening_and_malformed_list() -> None:
    payload = {
        "kind": "PodList",
        "items": [
            {
                "kind": "Pod",
                "metadata": {"name": "a"},
                "spec": {
                    "securityContext": {
                        "runAsNonRoot": True,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "c",
                            "image": "nginx:1.25",
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
                        }
                    ],
                },
            },
            {"kind": "Service", "metadata": {"name": "svc"}},
        ],
    }
    parsed = parse_text(json.dumps(payload), source="list.json")
    assert len(parsed.workloads) == 1
    assert parsed.ignored_objects == 1
    broken = parse_text(json.dumps({"kind": "DeploymentList", "items": "nope"}), source="bad.json")
    assert broken.malformed_lines


def test_new_hardening_and_correlation_rules() -> None:
    spec = {
        "securityContext": {
            "sysctls": [
                {"name": "net.ipv4.tcp_syncookies", "value": "1"},
                {"name": "kernel.unprivileged_bpf_disabled", "value": "0"},
            ]
        },
        "volumes": [{"name": "host", "hostPath": {"path": "/etc"}}],
        "containers": [
            {
                "name": "app",
                "image": "nginx:1.25",
                "securityContext": {
                    "privileged": True,
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["NET_RAW"]},
                },
                "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
            }
        ],
    }
    findings = audit([workload(spec)])["findings"]
    rules = {item["rule"]: item for item in findings}
    assert rules["missing_seccomp"]["severity"] == "medium"
    assert rules["capabilities_not_dropped"]["severity"] == "low"
    assert rules["unsafe_sysctl"]["message"].endswith("kernel.unprivileged_bpf_disabled")
    assert rules["container_escape_risk"]["severity"] == "high"
    assert all(item["entity"] == "prod/web" for item in findings)


def test_cli_config_and_error(tmp_path: Path, capsys: Any) -> None:
    manifest = tmp_path / "pod.json"
    manifest.write_text(
        json.dumps(
            {
                "kind": "Pod",
                "metadata": {"name": "p", "namespace": "ns"},
                "spec": {
                    "securityContext": {"runAsNonRoot": False},
                    "containers": [
                        {
                            "name": "c",
                            "image": "nginx:1.25",
                            "securityContext": {"allowPrivilegeEscalation": False},
                            "resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"ignore": ["missing_*", "capabilities_*", "runs_as_root"], "fail_on": "high"}),
        encoding="utf-8",
    )
    assert main([str(manifest), "--config", str(config), "--json"]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(manifest), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
