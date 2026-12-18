# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added flattening for any `*List` Kubernetes resource kind.
- Added `missing_seccomp`, `capabilities_not_dropped`, `unsafe_sysctl`, and `container_escape_risk` rules and entity fields for correlation.
- Added `--config` JSON settings and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

## [0.2.0] - 2026-12-18

### Added

- Added restricted YAML parser and `--input-format {auto,json,yaml}` with document separators.
- Added `sensitive_host_path`, `host_port`, `seccomp_unconfined`, and `writable_root_filesystem` rules.
- Added unit tests for the YAML subset parser and new rules.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.3.0]: https://github.com/noahv10fox-byte/k8s-audit/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/k8s-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/k8s-audit/releases/tag/v0.1.0
