# k8s-audit

`k8s-audit` is an offline Python CLI that audits Kubernetes workload JSON
exports. It highlights privileged containers, host namespaces, hostPath
mounts, root users, dangerous capabilities, allowed privilege escalation,
mutable images, literal secrets in environment variables, default service
account token mounts, and missing resource limits. Version **0.1.0**.

It reads local files only. It never connects to a cluster, applies manifests,
or contacts the network.

## Input formats

- A single workload object: `Pod`, `Deployment`, `DaemonSet`, `StatefulSet`,
  `ReplicaSet`, `Job`, or `CronJob`.
- A Kubernetes `List` object with an `items` array.
- A JSON array of objects.
- Newline-delimited JSON objects.

Generate input offline from an existing export with `kubectl get ... -o json`.
YAML is not parsed. Other kinds, such as `Service` or `ConfigMap`, are counted
as ignored objects. Malformed objects are counted, not raised as errors.

## Checks

- **high – `privileged_container`:** `securityContext.privileged` is `true`.
- **high – `host_namespace`:** `hostNetwork`, `hostPID`, or `hostIPC` is `true`.
- **high – `host_path_mount`:** a volume has a `hostPath` source.
- **high – `runs_as_root`:** effective `runAsUser` is `0` or `runAsNonRoot` is
  `false`. Container settings override pod settings.
- **high – `dangerous_capability`:** `capabilities.add` includes `ALL`,
  `SYS_ADMIN`, `NET_ADMIN`, `NET_RAW`, `SYS_PTRACE`, `SYS_MODULE`,
  `DAC_OVERRIDE`, `SETUID`, or `SETGID`.
- **high – `secret_in_env`:** a sensitive environment variable name has a
  literal `value` instead of `valueFrom`.
- **medium – `privilege_escalation_allowed`:** `allowPrivilegeEscalation` is not
  explicitly `false`.
- **medium – `mutable_image`:** the image has no digest and uses `:latest` or
  no tag, or the image field is missing.
- **low – `service_account_token`:** `automountServiceAccountToken` is not
  explicitly `false`.
- **low – `missing_resource_limits`:** a container lacks a CPU or memory limit.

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
k8s-audit k8s.json
k8s-audit k8s.json --json
k8s-audit k8s.json --min-severity high
k8s-audit k8s.json --fail-on-findings
python -m k8s_audit k8s.json
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `k8s.json` was a `List` with a hardened Pod `good`, a risky Deployment
`prod/web` with a privileged `app` container, and one `Service` object.

Command:

```bash
k8s-audit k8s.json
```

Real output:

```text
Scanned 1 file(s): 2 workload(s), 1 ignored object(s), 0 malformed line(s).
Findings (9):
  [HIGH] Deployment prod/web: host_namespace - hostNetwork is enabled
  [HIGH] Deployment prod/web: host_path_mount - volume 'root' mounts host path /
  [HIGH] Deployment prod/web container=app: dangerous_capability - adds dangerous capabilities: SYS_ADMIN
  [HIGH] Deployment prod/web container=app: privileged_container - container runs privileged
  [HIGH] Deployment prod/web container=app: secret_in_env - environment variable API_TOKEN has a literal value
  [MEDIUM] Deployment prod/web container=app: mutable_image - image 'nginx:latest' uses a mutable tag or has no digest
  [MEDIUM] Deployment prod/web container=app: privilege_escalation_allowed - allowPrivilegeEscalation is not set to false
  [LOW] Deployment prod/web: service_account_token - automountServiceAccountToken is not set to false
  [LOW] Deployment prod/web container=app: missing_resource_limits - missing resource limits: cpu, memory
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `source`, `line`, `kind`, `namespace`, `name`,
`container`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=k8s_audit --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- This is a baseline checklist for workload JSON, not a Kubernetes admission
  controller, policy engine, or full CIS benchmark.
- YAML files are not parsed. Convert them to JSON first, for example with
  `kubectl create --dry-run=client -o json` or a YAML-to-JSON converter.
- Only Pod, Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, and CronJob
  objects are audited. Cluster roles, RBAC bindings, NetworkPolicies, admission
  webhooks, and cluster-level settings are ignored.
- The checks inspect pod specs only. They do not evaluate `LimitRange`,
  `ResourceQuota`, admission defaults, or policy controllers that may add
  limits, security contexts, or token settings later.
- `runs_as_root` only flags explicit `runAsUser: 0` or `runAsNonRoot: false`.
  A missing setting is unknown and is not reported as root, even though it may
  resolve to root through image defaults.
- `secret_in_env` matches sensitive-looking variable names and literal values.
  It can miss unusual names and can flag non-secret configuration with a
  sensitive-looking name.
- `dangerous_capability` uses a fixed list of capabilities. It does not model
  Linux capability semantics in depth and does not flag dropped capabilities.
- `mutable_image` treats any `:latest` tag or missing tag as mutable unless a
  `@sha256:` digest is present. It does not verify signatures or registry
  provenance.
- Findings are deterministic per workload and container. There is no risk
  score, diff mode, baseline comparison, or namespace exemption.
