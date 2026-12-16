"""Baseline security checks for Kubernetes workloads."""

from __future__ import annotations

import re
from typing import Any

from k8s_audit.parser import Workload

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
DANGEROUS_CAPABILITIES = {
    "ALL",
    "DAC_OVERRIDE",
    "NET_ADMIN",
    "NET_RAW",
    "SETGID",
    "SETUID",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
}
SENSITIVE_ENV_RE = re.compile(
    r"(pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)",
    re.IGNORECASE,
)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_mutable_image(image: str) -> bool:
    if not image:
        return True
    if "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[-1].lower() == "latest"


def _finding(
    workload: Workload,
    rule: str,
    severity: str,
    message: str,
    container: str | None = None,
) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "source": workload.source,
        "line": workload.line,
        "kind": workload.kind,
        "namespace": workload.namespace,
        "name": workload.name,
        "container": container,
        "message": message,
    }


def _container_findings(
    workload: Workload,
    container: dict[str, Any],
    pod_security: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    name = _text(container.get("name")) or "unnamed"
    security = _dict(container.get("securityContext"))

    if security.get("privileged") is True:
        findings.append(
            _finding(
                workload,
                "privileged_container",
                "high",
                "container runs privileged",
                name,
            )
        )
    capabilities = _dict(security.get("capabilities")).get("add")
    if isinstance(capabilities, list):
        caps = {str(item).upper() for item in capabilities if isinstance(item, str)}
        dangerous = sorted(caps & DANGEROUS_CAPABILITIES)
        if dangerous:
            findings.append(
                _finding(
                    workload,
                    "dangerous_capability",
                    "high",
                    f"adds dangerous capabilities: {', '.join(dangerous)}",
                    name,
                )
            )
    if security.get("allowPrivilegeEscalation") is not False:
        findings.append(
            _finding(
                workload,
                "privilege_escalation_allowed",
                "medium",
                "allowPrivilegeEscalation is not set to false",
                name,
            )
        )

    run_as_user = security.get("runAsUser", pod_security.get("runAsUser"))
    run_as_non_root = security.get("runAsNonRoot", pod_security.get("runAsNonRoot"))
    is_uid_zero = isinstance(run_as_user, int) and not isinstance(run_as_user, bool)
    if (is_uid_zero and run_as_user == 0) or run_as_non_root is False:
        findings.append(
            _finding(
                workload,
                "runs_as_root",
                "high",
                "effective runAsUser is 0 or runAsNonRoot is false",
                name,
            )
        )

    image = _text(container.get("image"))
    if not image:
        findings.append(
            _finding(workload, "mutable_image", "medium", "container image is missing", name)
        )
    elif _is_mutable_image(image):
        findings.append(
            _finding(
                workload,
                "mutable_image",
                "medium",
                f"image '{image}' uses a mutable tag or has no digest",
                name,
            )
        )

    env = container.get("env")
    if isinstance(env, list):
        for item in env:
            if not isinstance(item, dict) or "valueFrom" in item or "value" not in item:
                continue
            env_name = _text(item.get("name"))
            value = item.get("value")
            if (
                env_name
                and isinstance(value, str)
                and value.strip()
                and SENSITIVE_ENV_RE.search(env_name)
            ):
                findings.append(
                    _finding(
                        workload,
                        "secret_in_env",
                        "high",
                        f"environment variable {env_name} has a literal value",
                        name,
                    )
                )
                break

    limits = _dict(_dict(container.get("resources")).get("limits"))
    missing = [resource for resource in ("cpu", "memory") if not limits.get(resource)]
    if missing:
        findings.append(
            _finding(
                workload,
                "missing_resource_limits",
                "low",
                f"missing resource limits: {', '.join(missing)}",
                name,
            )
        )
    return findings


def audit(workloads: list[Workload], min_severity: str = "low") -> dict[str, Any]:
    """Audit workloads and return a JSON-ready report."""

    findings: list[dict[str, Any]] = []
    for workload in workloads:
        spec = workload.pod_spec
        pod_security = _dict(spec.get("securityContext"))

        for field in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(field) is True:
                findings.append(
                    _finding(
                        workload,
                        "host_namespace",
                        "high",
                        f"{field} is enabled",
                    )
                )

        volumes = spec.get("volumes")
        if isinstance(volumes, list):
            for volume in volumes:
                if not isinstance(volume, dict):
                    continue
                host_path = _dict(volume.get("hostPath"))
                if host_path:
                    volume_name = _text(volume.get("name")) or "unnamed"
                    path = _text(host_path.get("path")) or "unknown"
                    findings.append(
                        _finding(
                            workload,
                            "host_path_mount",
                            "high",
                            f"volume '{volume_name}' mounts host path {path}",
                        )
                    )

        if spec.get("automountServiceAccountToken") is not False:
            findings.append(
                _finding(
                    workload,
                    "service_account_token",
                    "low",
                    "automountServiceAccountToken is not set to false",
                )
            )

        for key in ("initContainers", "containers", "ephemeralContainers"):
            items = spec.get(key)
            if not isinstance(items, list):
                continue
            for container in items:
                if isinstance(container, dict):
                    findings.extend(_container_findings(workload, container, pod_security))

    threshold = SEVERITY_RANK.get(min_severity, 2)
    filtered = [item for item in findings if SEVERITY_RANK[item["severity"]] <= threshold]
    filtered.sort(
        key=lambda item: (
            SEVERITY_RANK[item["severity"]],
            item["namespace"],
            item["name"],
            item["source"],
            item["line"],
            item["container"] or "",
            item["rule"],
        )
    )
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in filtered:
        counts[item["severity"]] += 1
        by_rule[item["rule"]] = by_rule.get(item["rule"], 0) + 1
    return {
        "summary": {
            "files_scanned": 0,
            "workloads": len(workloads),
            "ignored_objects": 0,
            "malformed_lines": 0,
            "findings": len(filtered),
            "by_severity": counts,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": filtered,
    }
