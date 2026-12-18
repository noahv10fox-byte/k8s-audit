"""Parse Kubernetes workload JSON, lists, and NDJSON exports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from k8s_audit.miniyaml import parse_documents

SUPPORTED_KINDS = {
    "CronJob",
    "DaemonSet",
    "Deployment",
    "Job",
    "Pod",
    "ReplicaSet",
    "StatefulSet",
}


@dataclass(frozen=True)
class Workload:
    """One Kubernetes workload with its pod spec."""

    source: str
    line: int
    kind: str
    namespace: str
    name: str
    pod_spec: dict[str, Any]


@dataclass
class ParsedK8s:
    """Workloads, malformed lines, and ignored non-workload objects."""

    workloads: list[Workload] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)
    ignored_objects: int = 0


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _pod_spec_for(kind: str, obj: dict[str, Any]) -> Any:
    if kind == "Pod":
        return obj.get("spec")
    spec = _dict(obj.get("spec"))
    if kind == "CronJob":
        job_spec = _dict(_dict(spec.get("jobTemplate")).get("spec"))
        template = _dict(job_spec.get("template"))
    else:
        template = _dict(spec.get("template"))
    return template.get("spec")


def _from_object(obj: Any, source: str, line: int) -> tuple[Workload | None, bool, str]:
    if not isinstance(obj, dict):
        return None, False, "record is not an object"
    kind = obj.get("kind")
    if not isinstance(kind, str) or not kind:
        return None, False, "object has no kind"
    if kind not in SUPPORTED_KINDS:
        return None, True, ""
    metadata = _dict(obj.get("metadata"))
    name = _text(metadata.get("name"))
    pod_spec = _pod_spec_for(kind, obj)
    if not name or not isinstance(pod_spec, dict):
        return None, False, f"{kind} is missing metadata.name or pod spec"
    namespace = _text(metadata.get("namespace")) or "default"
    return (
        Workload(
            source=source,
            line=line,
            kind=kind,
            namespace=namespace,
            name=name,
            pod_spec=pod_spec,
        ),
        False,
        "",
    )


def _add_object(parsed: ParsedK8s, obj: Any, source: str, line: int) -> None:
    if isinstance(obj, dict) and str(obj.get("kind", "")).endswith("List"):
        items = obj.get("items")
        if isinstance(items, list):
            for index, item in enumerate(items, start=1):
                _add_object(parsed, item, source, index)
            return
        parsed.malformed_lines.append((source, line, "List items is not a list"))
        return
    if isinstance(obj, list):
        for index, item in enumerate(obj, start=1):
            _add_object(parsed, item, source, index)
        return
    workload, ignored, error = _from_object(obj, source, line)
    if workload is not None:
        parsed.workloads.append(workload)
    elif ignored:
        parsed.ignored_objects += 1
    else:
        rendered = json.dumps(obj, ensure_ascii=False)[:200] if obj is not None else "null"
        parsed.malformed_lines.append((source, line, error or rendered))


def _looks_like_yaml(stripped: str) -> bool:
    for raw_line in stripped.splitlines()[:40]:
        line = raw_line.strip()
        if line.startswith(("apiVersion:", "kind:", "---")) or "kind:" in line.split("#", 1)[0]:
            return True
    return False


def parse_text(text: str, source: str = "<stdin>") -> ParsedK8s:
    """Parse JSON, YAML, List, array, or NDJSON content. Never raise on bad input."""

    parsed = ParsedK8s()
    stripped = text.strip()
    if not stripped:
        return parsed

    if stripped[0] in "[{":
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if payload is not None:
            _add_object(parsed, payload, source, 1)
            return parsed

    if _looks_like_yaml(stripped):
        return parse_yaml(text, source)

    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        _add_object(parsed, item, source, number)
    return parsed


def parse_yaml(text: str, source: str = "<stdin>") -> ParsedK8s:
    """Parse YAML manifests using the bundled YAML subset parser."""

    parsed = ParsedK8s()
    documents, errors = parse_documents(text)
    for line, document in documents:
        _add_object(parsed, document, source, line)
    for line, message in errors:
        parsed.malformed_lines.append((source, line, message[:200]))
    return parsed


def merge(parsed: ParsedK8s, other: ParsedK8s) -> None:
    parsed.workloads.extend(other.workloads)
    parsed.malformed_lines.extend(other.malformed_lines)
    parsed.ignored_objects += other.ignored_objects
