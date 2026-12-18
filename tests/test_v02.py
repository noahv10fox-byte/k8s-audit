import json
from pathlib import Path
from typing import Any

from k8s_audit.analyzer import audit
from k8s_audit.cli import main
from k8s_audit.miniyaml import parse_documents
from k8s_audit.parser import parse_text, parse_yaml

YAML_MANIFEST = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  labels:
    app: web
spec:
  replicas: 2
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: etc
          hostPath:
            path: /etc
        - name: cache
          hostPath:
            path: /var/cache/app
      containers:
        - name: app
          image: nginx:latest
          ports:
            - containerPort: 80
              hostPort: 8080
          securityContext:
            privileged: true
            readOnlyRootFilesystem: false
            seccompProfile:
              type: Unconfined
          env:
            - name: API_TOKEN
              value: literal-secret
          command:
            - sh
            - -c
            - |
              echo hello
              echo world
          resources:
            limits:
              cpu: "1"
              memory: 512Mi
---
apiVersion: v1
kind: Service
metadata:
  name: web
"""


def test_yaml_manifest_parsing_and_new_rules() -> None:
    parsed = parse_text(YAML_MANIFEST, source="app.yaml")
    assert len(parsed.workloads) == 1
    workload = parsed.workloads[0]
    assert (workload.kind, workload.namespace, workload.name) == ("Deployment", "prod", "web")
    assert parsed.ignored_objects == 1
    assert parsed.malformed_lines == []
    container = workload.pod_spec["containers"][0]
    assert container["command"][2] == "echo hello\necho world"
    assert container["resources"]["limits"] == {"cpu": "1", "memory": "512Mi"}
    assert workload.pod_spec["volumes"][1]["hostPath"]["path"] == "/var/cache/app"

    result = audit(parsed.workloads)
    found = {item["rule"] for item in result["findings"]}
    assert {
        "sensitive_host_path",
        "host_path_mount",
        "host_port",
        "privileged_container",
        "seccomp_unconfined",
        "writable_root_filesystem",
        "secret_in_env",
        "host_namespace",
    } <= found
    severities = {item["rule"]: item["severity"] for item in result["findings"]}
    assert severities["sensitive_host_path"] == "high"
    assert severities["host_port"] == "medium"
    assert severities["seccomp_unconfined"] == "medium"
    assert severities["writable_root_filesystem"] == "low"
    sensitive = [item for item in result["findings"] if item["rule"] == "sensitive_host_path"]
    assert len(sensitive) == 1
    assert "/etc" in sensitive[0]["message"]


def test_yaml_corrupt_and_edge_scalars() -> None:
    parsed = parse_yaml("apiVersion: v1\nkind: Pod\n\tmetadata:\n  name: bad\n", source="bad.yaml")
    assert parsed.workloads == []
    assert parsed.malformed_lines and parsed.malformed_lines[0][1] == 3

    parsed = parse_yaml("kind: Pod\nmetadata:\n  name: [unclosed\n", source="bad2.yaml")
    assert parsed.malformed_lines

    documents, errors = parse_documents(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: 'single''quote'\n"
        "  annotations:\n    note: >\n      folded text\n      second line\n"
        'spec:\n  containers:\n    - name: app\n      image: "nginx:1.25"\n'
        "      securityContext: {}\n"
        "      env:\n        - name: FLAG\n          value: true\n"
        "        - name: COUNT\n          value: 3\n"
        "        - name: EMPTY\n          value: null\n"
        "        - name: FLOAT\n          value: 1.5\n"
        "        - name: FLOW\n          value: [a, b]\n"
    )
    assert errors == []
    pod = documents[0][1]
    assert pod["metadata"]["name"] == "single'quote"
    assert pod["metadata"]["annotations"]["note"] == "folded text second line"
    env = pod["spec"]["containers"][0]["env"]
    assert env == [
        {"name": "FLAG", "value": True},
        {"name": "COUNT", "value": 3},
        {"name": "EMPTY", "value": None},
        {"name": "FLOAT", "value": 1.5},
        {"name": "FLOW", "value": ["a", "b"]},
    ]

    weird = parse_yaml(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n  unknown: 1\n"
        "spec:\n  containers:\n    - name: c\n      image: i\n      livenessProbe:\n"
        "        httpGet:\n          path: /\n        initialDelaySeconds: 5\n",
        source="nested.yaml",
    )
    assert weird.malformed_lines == []
    assert weird.workloads[0].pod_spec["containers"][0]["livenessProbe"]["initialDelaySeconds"] == 5
    malformed_doc = parse_yaml(
        "apiVersion: v1\nkind: Pod\n  bad: indent\n", source="badindent.yaml"
    )
    assert malformed_doc.malformed_lines
    trailing = parse_yaml(
        "apiVersion: v1\nkind: Pod\nmetadata: {}\nspec: {}\n- item\n", source="t.yaml"
    )
    assert trailing.malformed_lines or trailing.workloads == []
    scalar_seq = parse_documents("- one\n- two\n")
    assert scalar_seq[0][0][1] == ["one", "two"]
    blank = parse_documents("\n---\n")
    assert blank == ([], [])
    colon_in_quotes = parse_documents(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n  annotations:\n    a: 'http://x'\n"
    )
    assert colon_in_quotes[1] == []
    bad_colon = parse_documents("apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n  broken\n")
    assert bad_colon[1]
    empty_key = parse_documents("apiVersion: v1\nkind: Pod\nmetadata:\n  : x\n")
    assert empty_key[1]
    str_quote = parse_documents(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: \"bad escape \\q\"\n  namespace: 'n'\n"
    )
    assert str_quote[0][0][1]["metadata"]["name"] == "bad escape \\q"
    nested_list = parse_documents(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n"
        "    - name: c\n      image: i\n      ports:\n        - containerPort: 80\n"
        "          hostPort: 80\n"
        "        - containerPort: 81\n"
    )
    c = nested_list[0][0][1]["spec"]["containers"][0]
    assert c["ports"] == [{"containerPort": 80, "hostPort": 80}, {"containerPort": 81}]


def test_cli_yaml_and_gate(tmp_path: Path, capsys: Any) -> None:
    manifest = tmp_path / "app.yaml"
    manifest.write_text(YAML_MANIFEST, encoding="utf-8")
    assert main([str(manifest), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["workloads"] == 1
    assert payload["summary"]["ignored_objects"] == 1
    total = payload["summary"]["findings"]

    assert main([str(manifest), "--format", "sarif", "--input-format", "yaml"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total
    locations = [r for r in sarif["runs"][0]["results"] if "locations" in r]
    assert locations

    baseline = tmp_path / "baseline.json"
    assert main([str(manifest), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(manifest), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(manifest), "--ignore", "host_path_mount,writable_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 3
    assert main([str(manifest), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(manifest), "--min-severity", "high", "--json"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_text_and_missing(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.yaml"
    clean.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ok\nspec:\n"
        "  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n"
        "    seccompProfile:\n      type: RuntimeDefault\n"
        "  containers:\n    - name: app\n      image: nginx@sha256:" + "a" * 64 + "\n"
        "      securityContext:\n        allowPrivilegeEscalation: false\n"
        "        readOnlyRootFilesystem: true\n"
        "        capabilities:\n          drop: [ALL]\n"
        "      resources:\n        limits:\n          cpu: 100m\n          memory: 64Mi\n",
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert "No risky Kubernetes workload settings found." in capsys.readouterr().out
    assert main([str(tmp_path / "missing.yaml"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err
