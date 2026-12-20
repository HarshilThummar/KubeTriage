# KubeTriage

**Read-only multi-cluster Kubernetes incident triage, with privacy-first AI explanations.**

<!-- Add 30s demo GIF/screenshot here -->

Point KubeTriage at your kubeconfigs and get a prioritised list of what is broken across all your clusters, why it is probably broken, and what to run next. Use it from a Streamlit web UI or from the CLI (CI gates, cron, alerts). It only runs `kubectl get`/read calls and never changes your clusters.

## Why KubeTriage

- **Privacy-first AI explanations.** Ask OpenAI, Anthropic, or a local Ollama model to explain findings. Cluster, namespace and resource names are replaced with tokens before anything is sent, logs are never sent, you see the exact prompt first, and nothing is sent until you click Explain. Endpoints are SSRF-guarded (https only, no private or metadata addresses, no redirects; Ollama may use a local endpoint).
- **Multi-cluster incident scanning.** Scans every context in parallel and keeps going when one cluster is unreachable. Finds crash loops, OOM kills, image-pull failures, unschedulable or stuck pods, failed pods, node pressure, unbound PVCs, services without endpoints, stuck rollouts, failed jobs and warning events. Related symptoms are grouped into incidents.
- **Scan history with diffs.** Every scan is stored in a local SQLite file, so each finding is marked **new**, **resolved** or **persisting**, with a trend over time. Findings can be snoozed.
- **Security posture and API deprecation checks (opt-in, `--posture`).** Privileged/root containers, dangerous capabilities, host namespaces and hostPath mounts, `:latest` images, missing requests/limits and probes, plus objects last applied with a removed Kubernetes API.
- **CI/CD gate and metrics.** `--fail-on HIGH` sets the exit code, `--json-out` and `--sarif-out` write machine-readable results, and `--metrics-file` writes Prometheus textfile-collector metrics.
- **Alerting.** Slack, Microsoft Teams, email (SMTP), PagerDuty and a generic JSON webhook. Alerts carry titles, severities and resource names only, never evidence or logs.
- **Built-in runbooks and custom YAML rules.** Every finding gets diagnostic steps and a rollback path. Override severity, add your own runbooks, or ignore noise with a small YAML file.
- **Web UI and CLI.** Same engine behind both.

## Requirements

- Python 3.9+
- `kubectl`. On Linux and macOS it is downloaded automatically (checksum-verified) if it is not on your `PATH`.
- Kubeconfig files with read access to the resources you want to scan

## Installation

```bash
git clone https://github.com/HarshilThummar/KubeTriage.git
cd KubeTriage
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Quick start

### Web UI

```bash
streamlit run KubeTriage.py
```

Choose **Upload kubeconfig** (self-contained YAML files) or **Use local directory**, pick a cluster and namespace, and run the scan.

### CLI

By default KubeTriage reads kubeconfigs from `$HOME/.kube` (`*.yaml`, `*.yml`, or the standard `config` file). Override with `--config-dir` or `KUBETRIAGE_CONFIG_DIR`.

```bash
# List discovered contexts
python3 KubeTriage.py --list-contexts

# Scan every context and write a Markdown report
python3 KubeTriage.py --scan all --report reports/all-clusters.md

# Scan one cluster, one namespace
python3 KubeTriage.py --scan prod-cluster --namespace payments

# Use a specific kubeconfig directory
python3 KubeTriage.py --config-dir "$HOME/.kube" --scan all
```

### CI gate

```bash
# Exit 3 if anything HIGH or worse exists; exit 1 if a cluster could not be scanned
python3 KubeTriage.py --scan all --posture --fail-on HIGH --json-out out/findings.json

# SARIF for code-scanning dashboards
python3 KubeTriage.py --scan all --posture --sarif-out out/kubetriage.sarif
```

SARIF results use a synthetic location `k8s/<cluster>/<namespace>/<resource>.yaml` plus a logical location.

### Prometheus metrics

```bash
# Rescan every 5 minutes; write for node_exporter's textfile collector
python3 KubeTriage.py --scan all --watch 300 \
  --metrics-file /var/lib/node_exporter/kubetriage.prom
```

Metrics: `kubetriage_findings{cluster,severity}`, `kubetriage_health_score{cluster}`, `kubetriage_scan_success{cluster}`, `kubetriage_last_scan_timestamp_seconds`. Files are written atomically.

### Alerts

```bash
python3 KubeTriage.py --scan all --watch 300 --alert-on CRITICAL \
  --notify-slack https://hooks.slack.com/services/XXX
```

Other channels: `--notify-teams`, `--notify-email you@example.com`, `--notify-pagerduty ROUTING_KEY` (de-duplicated incidents), `--notify-webhook URL` (generic JSON). Webhooks must be `https`, and can come from `KUBETRIAGE_SLACK_WEBHOOK`, `KUBETRIAGE_TEAMS_WEBHOOK`, `KUBETRIAGE_PAGERDUTY_KEY` and `KUBETRIAGE_WEBHOOK`. Email uses `KUBETRIAGE_SMTP_HOST/PORT/USER/PASSWORD/FROM` with STARTTLS. Alerts fire for *new* findings unless `--alert-repeat` is set. Teams "Workflows" webhooks may need adjustment and are untested against real Teams.

## Details

### Posture checks

`--posture` (or the sidebar checkbox in the UI) adds best-practice and security checks. Findings are aggregated per workload, skip `kube-system`, and carry a **posture** chip. Init containers are checked, pods are attributed to their Deployment via the ReplicaSet owner, and removed-API detection (from the `last-applied-configuration` annotation) covers Deployments, Ingresses, HPAs, Jobs, PDBs, Services, DaemonSets, StatefulSets, CronJobs and RBAC objects.

Pod checks: a `Pending` pod is reported after 5 minutes (immediately if unschedulable), `ContainerCreating`/`PodInitializing` waits are ignored, and `Failed` (for example evicted) or `Unknown` pods are flagged.

### History, diffs and snoozing

- History lives in `~/.kubetriage/history.db` (or `$KUBETRIAGE_DB` / `--history-db`; `--no-history` disables). The last 200 scans per scope are kept, and stored findings keep their evidence and masked logs so resolved items stay inspectable.
- If some clusters fail to scan, only the successful clusters are tracked. The failed clusters' earlier findings are carried over, not reported as resolved.
- A finding is `persisting` only if it was in the immediately previous scan. Its ID includes the container name.
- Snooze known findings (maximum 1 year). Snoozed findings are hidden from the diff and trend:

```bash
python3 KubeTriage.py --snooze FINDING_ID --snooze-hours 72 --snooze-reason "waiting for vendor fix"
python3 KubeTriage.py --list-snoozes
python3 KubeTriage.py --unsnooze FINDING_ID
```

### Runbooks and custom rules

Add rules in `~/.kubetriage/rules.yaml` (or `$KUBETRIAGE_RULES` / `--rules`):

```yaml
- issue: "restarting"          # regexes: issue, namespace, resource, cluster
  namespace: "^payments$"
  severity: CRITICAL            # optional override
  runbook: {title: Payments crashloop, steps: ["Page payments on-call"], rollback: ["helm rollback payments"]}
- namespace: "^sandbox$"
  ignore: true                  # hide matching findings
```

### AI explanations

OpenAI, Anthropic, or Ollama / OpenAI-compatible endpoints. Keys come from `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` or a session-only field in the UI. Names are tokenised before sending and restored in the answer. The AI output is a hint, not a verdict.

### kubectl and timeouts

If `kubectl` is not on `PATH`, KubeTriage downloads the official binary from `dl.k8s.io`, verifies its SHA-256, and caches it in `~/.cache/kubetriage/bin` (override with `$KUBETRIAGE_BIN_DIR`; owner-only, re-verified before each reuse). Set the per-call timeout with `--kubectl-timeout SECONDS` or `$KUBETRIAGE_KUBECTL_TIMEOUT` (default 45). `--max-events` limits event findings per cluster.

## Hosting

KubeTriage can be hosted (for example on Streamlit Community Cloud), with these caveats:

- **Clusters must be reachable from the host.** Private or VPN-only API endpoints will not work; run it locally instead.
- **Uploaded kubeconfigs must be self-contained.** Use embedded certificate data or token credentials. `exec`/`auth-provider` plugins and external file references are rejected on purpose.
- **Treat uploads as secrets.** They are written to a temporary directory for the session. Deploy only over HTTPS with access control, and use least-privilege, read-only credentials.
- **Local directory mode** reads files from the server's filesystem, so it is only meaningful on your own machine.
- Downloading `kubectl` needs outbound HTTPS to `dl.k8s.io` (Linux and macOS, amd64/arm64). If that is blocked, install `kubectl` manually.

## Security

- Read-only by design. Use least-privilege Kubernetes RBAC credentials.
- Keep kubeconfig files out of source control and review reports before sharing: they can contain internal resource names.
- **Outbound URL guard (SSRF).** Webhooks, AI endpoints and kubeconfig `server` / `proxy-url` values must use `https` and may not point at loopback, private, link-local or cloud-metadata addresses; redirects are not followed. Ollama may use a local `http` endpoint, but metadata addresses stay blocked. For intentional internal endpoints set `KUBETRIAGE_ALLOW_PRIVATE_URLS=1`. The check resolves the host once, so it does not fully defend against DNS rebinding.
- Secrets in evidence and logs are masked on a best-effort basis (auth headers, `password`/`token`/`api_key` pairs, AWS keys).
- Validate suggested actions before applying changes to a cluster.

## Limitations

KubeTriage provides heuristic diagnostics, not guaranteed root-cause analysis. Incident grouping is a heuristic. It does not replace application log analysis, metrics-based monitoring, or cloud-provider troubleshooting.

## Development

```bash
pip install -r requirements.txt
python -m unittest discover -s tests
```

## License

[MIT](LICENSE) © 2026 Harshil Thummar
