import json
from pathlib import Path
from typing import Any

from k8s_audit import __version__
from k8s_audit.cli import main, render_text

SAMPLE = {
    "kind": "List",
    "items": [
        {
            "kind": "Pod",
            "metadata": {"name": "good", "namespace": "default"},
            "spec": {
                "automountServiceAccountToken": False,
                "securityContext": {
                    "runAsNonRoot": True,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "app",
                        "image": "nginx@sha256:" + "a" * 64,
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                    }
                ],
            },
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "template": {
                    "spec": {
                        "hostNetwork": True,
                        "volumes": [{"name": "root", "hostPath": {"path": "/"}}],
                        "containers": [
                            {
                                "name": "app",
                                "image": "nginx:latest",
                                "securityContext": {
                                    "privileged": True,
                                    "capabilities": {"add": ["SYS_ADMIN"]},
                                },
                                "env": [{"name": "API_TOKEN", "value": "plain"}],
                            }
                        ],
                    }
                }
            },
        },
        {"kind": "Service", "metadata": {"name": "web"}},
    ],
}


def test_cli_json_and_severity_filter(tmp_path: Path, capsys: Any) -> None:
    manifest = tmp_path / "k8s.json"
    manifest.write_text(json.dumps(SAMPLE), encoding="utf-8")
    assert main([str(manifest), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["workloads"] == 2
    assert payload["summary"]["ignored_objects"] == 1
    assert payload["summary"]["malformed_lines"] == 0
    assert payload["summary"]["by_rule"]["privileged_container"] == 1
    assert payload["errors"] == []

    assert main([str(manifest), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    manifest = tmp_path / "k8s.json"
    manifest.write_text(json.dumps(SAMPLE), encoding="utf-8")
    assert main([str(manifest)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 2 workload(s), 1 ignored object(s), 0 malformed line(s)." in text
    assert "Findings (" in text
    assert "[HIGH]" in text
    assert "Deployment prod/web container=app: privileged_container" in text

    assert main([str(manifest), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps(SAMPLE["items"][0]), encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky Kubernetes workload settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.json"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.json")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.3.0"
    assert "0.3.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "workloads": 0,
            "ignored_objects": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky Kubernetes workload settings found." in render_text(result)
