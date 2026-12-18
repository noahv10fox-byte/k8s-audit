# k8s-audit

`k8s-audit` is an offline Python CLI that audits Kubernetes workload manifests. It checks pod security context, host access, capabilities, images, secrets, and resource limits. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses Kubernetes JSON objects, `List` exports, arrays, NDJSON, and plain YAML manifests for Pods, Deployments, DaemonSets, StatefulSets, ReplicaSets, Jobs, and CronJobs.
- Detects privileged containers, host namespaces, hostPath mounts, root users, dangerous capabilities, allowed privilege escalation, mutable images, literal secret environment values, default service account token mounts, and missing CPU or memory limits.
- **high** – `sensitive_host_path` for hostPath mounts of `/`, `/etc`, `/var/run/docker.sock`, `/proc`, and similar paths.
- **medium** – `host_port` and `seccomp_unconfined`.
- **low** – `writable_root_filesystem` when a container explicitly sets `readOnlyRootFilesystem: false`.
- **medium** – `missing_seccomp`: no seccomp profile configured; **low** – `capabilities_not_dropped`: `capabilities.drop` does not include `ALL`; **medium** – `unsafe_sysctl`: sysctl outside the Kubernetes safe set; **high** – `container_escape_risk`: privileged container combined with host namespaces or hostPath mounts.

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

JSON, NDJSON, and YAML (`--input-format {auto,json,yaml}`). The YAML support is a restricted stdlib parser for block mappings, sequences, scalars, quoted strings, inline lists, and document separators; anchors, aliases, tags, and multi-line scalars are not supported and are reported as malformed. Flattens any `*List` kind (for example `PodList` or `DeploymentList`) in addition to `List`, arrays, JSON, NDJSON, and multi-document YAML.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
k8s-audit manifests.yaml
kubectl get pods -A -o json > pods.json && k8s-audit pods.json --fail-on high
k8s-audit deploy.yaml --min-severity medium --format sarif
k8s-audit manifests.yaml --write-baseline k8s-baseline.json
k8s-audit pod.yaml --config policy.json --correlate --fail-on high
python -m k8s_audit pod.yaml
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
k8s-audit pod.yaml --write-baseline baseline.json
k8s-audit pod.yaml --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `pod.yaml`:

```text
apiVersion: v1
kind: Pod
metadata:
  name: debug
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
        readOnlyRootFilesystem: false
      volumeMounts:
        - name: host
          mountPath: /host
  volumes:
    - name: host
      hostPath:
        path: /etc
```

Command:

```bash
k8s-audit pod.yaml
```

Output:

```text
Scanned 1 file(s): 1 workload(s), 0 ignored object(s), 0 malformed line(s).
Findings (12):
  [HIGH] Pod default/debug: container_escape_risk - privileged container combined with host namespaces or hostPath mounts
  [HIGH] Pod default/debug: host_namespace - hostNetwork is enabled
  [HIGH] Pod default/debug: host_path_mount - volume 'host' mounts host path /etc
  [HIGH] Pod default/debug: sensitive_host_path - volume 'host' mounts sensitive host path /etc
  [HIGH] Pod default/debug container=app: privileged_container - container runs privileged
  [MEDIUM] Pod default/debug container=app: missing_seccomp - no seccomp profile is configured (RuntimeDefault recommended)
  [MEDIUM] Pod default/debug container=app: mutable_image - image 'nginx:latest' uses a mutable tag or has no digest
  [MEDIUM] Pod default/debug container=app: privilege_escalation_allowed - allowPrivilegeEscalation is not set to false
  [LOW] Pod default/debug: service_account_token - automountServiceAccountToken is not set to false
  [LOW] Pod default/debug container=app: capabilities_not_dropped - capabilities.drop does not include ALL
  [LOW] Pod default/debug container=app: missing_resource_limits - missing resource limits: cpu, memory
  [LOW] Pod default/debug container=app: writable_root_filesystem - readOnlyRootFilesystem is set to false
Summary: 12 finding(s) [high=5 medium=3 low=4], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=k8s_audit --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- YAML parsing is intentionally minimal: YAML anchors, aliases, block scalars (`|`, `>`), and custom tags are not interpreted.
- Checks are manifest-based and do not inspect cluster admission policies, RBAC, or runtime state.
- Ignored non-workload kinds are counted in the summary rather than analyzed.
- RBAC, NetworkPolicy, admission control, and runtime behavior are out of scope; the tool audits pod specs only.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
