# KubeTriage

**A lightweight, read-only Kubernetes incident triage tool built with Python.**

KubeTriage helps DevOps engineers identify common Kubernetes issues across multiple clusters, from a Streamlit web UI or a command-line tool.

## Features

- Discover Kubernetes contexts from kubeconfig YAML files.
- Scan multiple configured clusters in one run.
- Detect unhealthy pods, image-pull failures, container restarts, and OOM kills.
- Identify node readiness and resource-pressure issues.
- Detect unbound PersistentVolumeClaims.
- Inspect Kubernetes warning events.
- Generate consolidated Markdown incident reports.
- Continue scanning when an individual cluster is unavailable.
- Provide actionable troubleshooting suggestions.

## Requirements

- Python 3.9+
- Python packages from `requirements.txt` (Streamlit, PyYAML)
- `kubectl` (on Linux/macOS it is downloaded automatically if missing; see [Hosting](#hosting))
- Valid kubeconfig files and cluster credentials
- Read permissions for the Kubernetes resources being scanned

## Installation

```bash
git clone https://github.com/HarshilThummar/KubeTriage.git
cd KubeTriage
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Web UI

```bash
streamlit run KubeTriage.py
```

Choose **Upload kubeconfig** (self-contained YAML files) or **Use local directory**, then select a cluster and namespace and run the scan.

### Command line

List discovered contexts:

```bash
python3 KubeTriage.py --list-contexts
```

Scan all discovered contexts:

```bash
python3 KubeTriage.py --scan all --report reports/all-clusters.md
```

Scan one cluster:

```bash
python3 KubeTriage.py --scan duploinfra-dev
```

Scan a specific namespace:

```bash
python3 KubeTriage.py \
  --scan duploinfra-dev \
  --namespace duploservices-kavia-dev \
  --report reports/dev-report.md
```

Specify a directory containing kubeconfig files:

```bash
python3 KubeTriage.py --config-dir "$HOME/.kube" --scan all
```

By default, KubeTriage looks for YAML kubeconfig files in `~/Downloads/Duplo Kube Configs`. Override it with `--config-dir` or the `KUBETRIAGE_CONFIG_DIR` environment variable.

## Hosting

KubeTriage can be hosted (for example on Streamlit Community Cloud), with these caveats:

- **kubectl is fetched automatically.** Hosted servers usually lack `kubectl`. If it is not on `PATH`, KubeTriage downloads the official binary from `dl.k8s.io` on first use, verifies its SHA-256 checksum, caches it in the system temp directory, and reuses it until the container restarts. The first scan after a restart may take a few extra seconds. This needs outbound HTTPS access to `dl.k8s.io` and is supported on Linux and macOS (amd64/arm64). If the download is blocked, install `kubectl` on the server manually.
- **Clusters must be reachable from the host.** A hosted app connects from the cloud provider's network. Private or VPN-only API endpoints will not work; run KubeTriage locally in that case.
- **Uploaded kubeconfigs must be self-contained.** Use embedded certificate data or token credentials. `exec`/`auth-provider` plugins and external file references are rejected on purpose.
- **Treat uploads as secrets.** Kubeconfigs are sent to the server and written to a temporary directory for the duration of the session. Deploy only over HTTPS with access control, and use least-privilege, read-only credentials.
- **Local directory mode** reads files from the server's filesystem, so it is only meaningful when you run the app on your own machine.

## How it works

KubeTriage uses `kubectl` to retrieve Kubernetes resource state, evaluates common failure patterns, and presents findings with supporting evidence and recommended diagnostic steps.

The scanner is designed to be read-only. It does not intentionally modify Kubernetes resources.

## Security

- Use least-privilege Kubernetes RBAC permissions.
- Keep kubeconfig files and credentials out of source control.
- Review reports before sharing them because they may contain internal resource names and infrastructure details.
- Validate suggested actions before applying changes to a cluster.

## Limitations

KubeTriage provides heuristic diagnostics, not guaranteed root-cause analysis. It does not currently replace application log analysis, metrics-based monitoring, or cloud-provider troubleshooting.

## Roadmap

- Deduplicate related symptoms into a single incident.
- Improve plain-English explanations and root-cause hints.
- Add tests for common Kubernetes failure scenarios.
- Add structured JSON output and CI integration.
- Expand EKS-specific diagnostics.

## License

See the repository's LICENSE file.
