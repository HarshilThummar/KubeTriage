# KubeTriage

**A lightweight, read-only Kubernetes incident triage tool built with Python.**

KubeTriage helps DevOps engineers identify common Kubernetes issues across multiple clusters using a single command-line tool.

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
- `kubectl`
- Valid kubeconfig files and cluster credentials
- Read permissions for the Kubernetes resources being scanned

## Installation

Clone the repository:

```bash
git clone https://github.com/HarshilThummar/KubeTriage.git
cd KubeTriage
```

Ensure `kubectl` is installed and can authenticate to the intended clusters.

## Usage

List discovered contexts:

```bash
python3 kubetriage.py --list-contexts
```

Scan all discovered contexts:

```bash
python3 kubetriage.py --scan all --report reports/all-clusters.md
```

Scan one cluster:

```bash
python3 kubetriage.py --scan duploinfra-dev
```

Scan a specific namespace:

```bash
python3 kubetriage.py \
  --scan duploinfra-dev \
  --namespace duploservices-kavia-dev \
  --report reports/dev-report.md
```

Specify a directory containing kubeconfig files:

```bash
python3 kubetriage.py \
  --config-dir "$HOME/.kube" \
  --scan all
```

By default, KubeTriage discovers YAML kubeconfig files in:

```text
~/Downloads/Duplo Kube Configs
```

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
