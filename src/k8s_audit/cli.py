"""Command line interface for k8s-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from k8s_audit import __version__
from k8s_audit.analyzer import audit
from k8s_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from k8s_audit.parser import ParsedK8s, merge, parse_text, parse_yaml

PROG = "k8s-audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit Kubernetes workload JSON or YAML exports for risky pod settings.",
    )
    parser.add_argument("files", nargs="+", help="Kubernetes JSON, NDJSON, or YAML files to audit.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "json", "yaml"),
        default="auto",
        help="Input format: JSON/NDJSON or YAML manifests (default: auto).",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['workloads']} workload(s), "
        f"{summary['ignored_objects']} ignored object(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky Kubernetes workload settings found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        container = f" container={item['container']}" if item["container"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['kind']} {item['namespace']}/{item['name']}"
            f"{container}: {item['rule']} - {item['message']}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedK8s()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        if args.input_format == "yaml":
            merge(parsed, parse_yaml(text, source=raw_path))
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = audit(parsed.workloads, min_severity=min_severity)
    result["summary"]["ignored_objects"] = parsed.ignored_objects
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
