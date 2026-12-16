"""Command line interface for k8s-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from k8s_audit import __version__
from k8s_audit.analyzer import audit
from k8s_audit.parser import ParsedK8s, merge, parse_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8s-audit",
        description="Audit Kubernetes workload JSON exports for risky pod settings.",
    )
    parser.add_argument("files", nargs="+", help="Kubernetes JSON or NDJSON files to audit.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when at least one finding is reported.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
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
        merge(parsed, parse_text(text, source=raw_path))
    result = audit(parsed.workloads, min_severity=args.min_severity)
    result["summary"]["files_scanned"] = scanned
    result["summary"]["ignored_objects"] = parsed.ignored_objects
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    result["errors"] = errors
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    if scanned == 0 and errors:
        return 2
    if args.fail_on_findings and result["findings"]:
        return 1
    return 0
