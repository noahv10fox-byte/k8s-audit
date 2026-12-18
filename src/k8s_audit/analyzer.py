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
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ping_group_range",
    "net.ipv4.tcp_syncookies",
}
SENSITIVE_HOST_PREFIXES = (
    "/boot",
    "/dev",
    "/etc",
    "/proc",
    "/root",
    "/sys",
    "/var/lib/docker",
    "/var/lib/kubelet",
    "/var/run/docker.sock",
)


def _is_sensitive_host_path(path: str) -> bool:
    normalized = path.rstrip("/") or "/"
    if normalized == "/":
        return True
    return any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in SENSITIVE_HOST_PREFIXES
    )


def _is_unconfined(security: dict[str, Any], pod_security: dict[str, Any]) -> bool:
    for context in (security, pod_security):
        seccomp = _dict(context.get("seccompProfile"))
        if _text(seccomp.get("type")) == "Unconfined":
            return True
        apparmor = _dict(context.get("appArmorProfile"))
        if _text(apparmor.get("type")) == "Unconfined":
            return True
    return False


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
        "entity": f"{workload.namespace}/{workload.name}",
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
    if _is_unconfined(security, pod_security):
        findings.append(
            _finding(
                workload,
                "seccomp_unconfined",
                "medium",
                "seccomp or AppArmor profile is explicitly Unconfined",
                name,
            )
        )
    elif not security.get("seccompProfile") and not pod_security.get("seccompProfile"):
        findings.append(
            _finding(
                workload,
                "missing_seccomp",
                "medium",
                "no seccomp profile is configured (RuntimeDefault recommended)",
                name,
            )
        )
    capability_config = _dict(security.get("capabilities"))
    dropped = capability_config.get("drop")
    dropped_all = isinstance(dropped, list) and any(
        isinstance(item, str) and item.upper() == "ALL" for item in dropped
    )
    if not dropped_all:
        findings.append(
            _finding(
                workload,
                "capabilities_not_dropped",
                "low",
                "capabilities.drop does not include ALL",
                name,
            )
        )
    if security.get("readOnlyRootFilesystem") is False:
        findings.append(
            _finding(
                workload,
                "writable_root_filesystem",
                "low",
                "readOnlyRootFilesystem is set to false",
                name,
            )
        )
    ports = container.get("ports")
    if isinstance(ports, list):
        exposed: list[str] = []
        for port in ports:
            if not isinstance(port, dict):
                continue
            host_port = port.get("hostPort")
            container_port = port.get("containerPort")
            if isinstance(host_port, int) and not isinstance(host_port, bool) and host_port > 0:
                exposed.append(f"{host_port}->{container_port}")
        if exposed:
            findings.append(
                _finding(
                    workload,
                    "host_port",
                    "medium",
                    f"container binds host ports: {', '.join(exposed)}",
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
        host_namespace = False
        host_mount = False
        privileged = False

        for field in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(field) is True:
                host_namespace = True
                findings.append(
                    _finding(
                        workload,
                        "host_namespace",
                        "high",
                        f"{field} is enabled",
                    )
                )

        sysctls = pod_security.get("sysctls")
        if isinstance(sysctls, list):
            for sysctl in sysctls:
                if not isinstance(sysctl, dict):
                    continue
                sysctl_name = _text(sysctl.get("name"))
                if sysctl_name and sysctl_name not in SAFE_SYSCTLS:
                    findings.append(
                        _finding(
                            workload,
                            "unsafe_sysctl",
                            "medium",
                            f"unsafe sysctl is set: {sysctl_name}",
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
                    host_mount = True
                    findings.append(
                        _finding(
                            workload,
                            "host_path_mount",
                            "high",
                            f"volume '{volume_name}' mounts host path {path}",
                        )
                    )
                    if _is_sensitive_host_path(path):
                        findings.append(
                            _finding(
                                workload,
                                "sensitive_host_path",
                                "high",
                                f"volume '{volume_name}' mounts sensitive host path {path}",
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
                    container_findings = _container_findings(workload, container, pod_security)
                    if any(item["rule"] == "privileged_container" for item in container_findings):
                        privileged = True
                    findings.extend(container_findings)

        if privileged and (host_namespace or host_mount):
            findings.append(
                _finding(
                    workload,
                    "container_escape_risk",
                    "high",
                    "privileged container combined with host namespaces or hostPath mounts",
                )
            )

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
