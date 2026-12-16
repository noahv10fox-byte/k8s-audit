# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse Kubernetes JSON objects, `List` exports, arrays, and NDJSON for Pods, Deployments, DaemonSets, StatefulSets, ReplicaSets, Jobs, and CronJobs.
- Detect privileged containers, host namespaces, hostPath mounts, root users, dangerous capabilities, allowed privilege escalation, mutable images, literal secret environment values, default service account token mounts, and missing CPU or memory limits.
- Ignore non-workload kinds and count malformed objects.
- Severity levels, `--min-severity`, and `--fail-on-findings`.
- Text and JSON reports.
- CLI entry point `k8s-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/k8s-audit/releases/tag/v0.1.0
