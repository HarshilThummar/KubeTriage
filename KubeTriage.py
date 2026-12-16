#!/usr/bin/env python3
# KubeTriage: read-only multi-cluster Kubernetes incident triage.
# Streamlit UI: streamlit run KubeTriage.py
# CLI mode: python3 KubeTriage.py --scan CONTEXT --namespace NAMESPACE --report reports/report.md

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CONFIG_DIR = Path.home() / "Downloads" / "Duplo Kube Configs"
CONFIG_EXTENSIONS = {".yaml", ".yml"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
KUBECTL_FALLBACK_VERSION = "v1.30.0"


def ensure_kubectl():
    """Return True if kubectl is usable, downloading the official binary if missing.

    Hosted environments (e.g. Streamlit Cloud) don't ship kubectl. The binary is
    fetched from dl.k8s.io, verified against its published SHA-256, cached in a
    temp dir, and that dir is added to PATH for subprocess calls.
    """
    if shutil.which("kubectl"):
        return True
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if system not in ("linux", "darwin") or not arch:
        return False
    bin_dir = Path(tempfile.gettempdir()) / "kubetriage-bin"
    target = bin_dir / "kubectl"
    if not target.exists():
        try:
            bin_dir.mkdir(parents=True, exist_ok=True)
            try:
                with urllib.request.urlopen("https://dl.k8s.io/release/stable.txt", timeout=15) as r:
                    version = r.read().decode().strip()
                if not version.startswith("v"):
                    version = KUBECTL_FALLBACK_VERSION
            except Exception:
                version = KUBECTL_FALLBACK_VERSION
            base = f"https://dl.k8s.io/release/{version}/bin/{system}/{arch}/kubectl"
            with urllib.request.urlopen(base, timeout=120) as r:
                data = r.read()
            with urllib.request.urlopen(base + ".sha256", timeout=15) as r:
                expected = r.read().decode().split()[0]
            if hashlib.sha256(data).hexdigest() != expected:
                return False
            tmp = target.with_suffix(".part")
            tmp.write_bytes(data)
            tmp.chmod(0o755)
            tmp.replace(target)
        except Exception as exc:
            print(f"WARNING: could not download kubectl: {exc}", file=sys.stderr)
            return False
    os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
    return bool(shutil.which("kubectl"))


def run_command(command, timeout=45):
    try:
        result = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Timed out after {timeout}s: {' '.join(command)}")
    if result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip() or "Unknown command error"
        raise RuntimeError(f"{' '.join(command)} failed: {message}")
    return result.stdout


def run_kubectl(kubeconfig, context, args):
    command = [
        "kubectl",
        "--kubeconfig", str(kubeconfig),
        "--context", context,
    ] + args
    output = run_command(command)
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"kubectl returned invalid JSON for {' '.join(args)}: {exc}")


def discover_contexts(config_dir):
    """Return (kubeconfig path, context name) pairs for YAML kubeconfig files."""
    if not config_dir.is_dir():
        raise RuntimeError(f"Kubeconfig directory does not exist: {config_dir}")

    pairs = []
    files = sorted(
        p for p in config_dir.iterdir()
        if p.is_file() and p.suffix.lower() in CONFIG_EXTENSIONS
    )
    for path in files:
        try:
            output = run_command([
                "kubectl", "--kubeconfig", str(path), "config", "get-contexts", "-o", "name"
            ], timeout=20)
        except RuntimeError as exc:
            print(f"WARNING: Skipping {path.name}: {exc}", file=sys.stderr)
            continue
        for context in (line.strip() for line in output.splitlines()):
            if context:
                pairs.append((path, context))

    # A kubeconfig may contain duplicate contexts; preserve distinct file/context pairs.
    return pairs


def add_finding(findings, cluster, namespace, resource, severity, issue, evidence, action):
    findings.append({
        "cluster": cluster,
        "severity": severity,
        "namespace": namespace or "-",
        "resource": resource or "-",
        "issue": issue,
        "evidence": evidence,
        "action": action,
    })


def concise_event_evidence(messages, max_chars=500):
    """Choose the most diagnostic event message without dumping repeated event history."""
    if not messages:
        return ""
    unique = []
    seen = set()
    for raw in messages:
        message = " ".join((raw or "").split())
        if not message or message in seen:
            continue
        seen.add(message)
        unique.append(message)

    # Prefer concrete registry/controller errors over generic retry/backoff messages.
    priority_tokens = (
        "not found", "unauthorized", "authentication required", "denied",
        "timed out", "no such host", "connection refused", "failed to pull",
        "failedscheduling", "failedmount", "failedattachvolume",
    )
    def score(message):
        low = message.lower()
        return (
            0 if any(token in low for token in priority_tokens) else 1,
            len(message),
        )
    chosen = sorted(unique, key=score)
    result = chosen[0]
    if len(result) > max_chars:
        result = result[:max_chars - 3].rstrip() + "..."
    if len(unique) > 1:
        result += f" (selected from {len(unique)} distinct event messages)"
    return result


def analyze_pods(pods, findings, cluster, namespace_filter=None):
    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        namespace = meta.get("namespace", "default")
        if namespace_filter and namespace != namespace_filter:
            continue

        name = meta.get("name", "unknown")
        resource = f"Pod/{name}"
        status = pod.get("status", {})
        phase = status.get("phase", "Unknown")
        container_statuses = (
            (status.get("initContainerStatuses") or [])
            + (status.get("containerStatuses") or [])
        )
        waiting_states = []
        restart_total = 0
        oom_containers = []

        for container in container_statuses:
            container_name = container.get("name", "?")
            restart_total += int(container.get("restartCount", 0) or 0)
            state = container.get("state", {}) or {}
            waiting_state = state.get("waiting", {}) or {}
            if waiting_state.get("reason"):
                waiting_states.append({
                    "container": container_name,
                    "reason": waiting_state.get("reason", ""),
                    "message": waiting_state.get("message", ""),
                })
            last_terminated = ((container.get("lastState") or {}).get("terminated") or {})
            if last_terminated.get("reason") == "OOMKilled":
                oom_containers.append(container_name)

        image_waits = [
            item for item in waiting_states
            if item["reason"] in ("ErrImagePull", "ImagePullBackOff")
        ]
        image_messages = " ".join(
            item["message"] for item in image_waits if item.get("message")
        ).lower()

        if image_waits:
            reasons = ", ".join(sorted({item["reason"] for item in image_waits}))
            if any(token in image_messages for token in ("not found", "manifest unknown", "no such image")):
                likely_cause = "The requested image repository or tag probably does not exist."
                action = (
                    "Verify the image repository and tag in the workload spec. "
                    "For example, check `kubectl get pod " + name + " -n " + namespace +
                    " -o jsonpath='{.spec.containers[*].image}'` and confirm that exact tag exists in the registry."
                )
            elif any(token in image_messages for token in ("unauthorized", "authentication required", "denied: requested access")):
                likely_cause = "The registry rejected the pull, likely because credentials or permissions are missing or invalid."
                action = (
                    "Check imagePullSecrets, the workload's ServiceAccount, registry permissions, and token expiry. "
                    "Do not print or share secret values."
                )
            elif any(token in image_messages for token in ("timeout", "i/o timeout", "no such host", "connection refused", "temporary failure")):
                likely_cause = "The node may be unable to reach the image registry or resolve its hostname."
                action = "Check node-to-registry connectivity, DNS, proxy/firewall rules, and registry availability."
            else:
                likely_cause = "Kubernetes could not pull the container image; the available evidence does not yet identify the exact cause."
                action = "Run `kubectl describe pod " + name + " -n " + namespace + "` and inspect the latest Failed event for the registry error."
            evidence_parts = [f"Container state: {reasons}"]
            for item in image_waits:
                if item.get("message"):
                    evidence_parts.append(f"{item['container']}: {item['message']}")
            add_finding(
                findings, cluster, namespace, resource, "HIGH",
                "Image pull failed", "; ".join(evidence_parts),
                f"Likely cause: {likely_cause} Next step: {action}"
            )
        else:
            if phase == "Pending":
                unschedulable = next(
                    (
                        cond for cond in (status.get("conditions") or [])
                        if cond.get("type") == "PodScheduled" and cond.get("status") == "False"
                    ),
                    None,
                )
                if unschedulable:
                    reason = unschedulable.get("reason", "Unschedulable")
                    msg = unschedulable.get("message") or "Pod cannot be scheduled."
                    add_finding(
                        findings, cluster, namespace, resource, "HIGH",
                        f"Pod is Pending ({reason})",
                        msg,
                        f"Run `kubectl describe pod {name} -n {namespace}` and check node capacity, taints/tolerations, affinity, and PVCs."
                    )
                else:
                    add_finding(
                        findings, cluster, namespace, resource, "HIGH", "Pod is not running yet",
                        "Pod phase is Pending and no image-pull failure was detected in container status.",
                        f"Run `kubectl describe pod {name} -n {namespace}` and check scheduling events, node capacity, taints, and PVCs."
                    )

            for item in waiting_states:
                reason = item["reason"]
                if reason in ("ErrImagePull", "ImagePullBackOff"):
                    continue
                severity = "HIGH" if reason in (
                    "CrashLoopBackOff", "CreateContainerConfigError", "CreateContainerError"
                ) else "MEDIUM"
                if reason == "CrashLoopBackOff":
                    issue = "Container keeps restarting"
                    action = (
                        f"Check current logs with `kubectl logs {name} -n {namespace} -c {item['container']}` "
                        f"and previous logs with `kubectl logs {name} -n {namespace} -c {item['container']} --previous`."
                    )
                elif reason == "CreateContainerConfigError":
                    issue = "Container configuration could not be loaded"
                    action = "Check referenced ConfigMaps, Secrets, environment variables, and the pod's Events."
                else:
                    issue = f"Container is waiting: {reason}"
                    action = f"Describe pod {name} in namespace {namespace} and inspect the container state and Events."
                evidence = f"Container {item['container']}: {reason}"
                if item.get("message"):
                    evidence += f" — {item['message']}"
                add_finding(findings, cluster, namespace, resource, severity, issue, evidence, action)

        if oom_containers:
            add_finding(
                findings, cluster, namespace, resource, "HIGH", "Container was terminated for using too much memory",
                "OOMKilled was recorded for: " + ", ".join(sorted(set(oom_containers))),
                "Check container memory requests/limits and actual usage; inspect previous logs and memory metrics."
            )
        elif restart_total >= 5 and not image_waits:
            add_finding(
                findings, cluster, namespace, resource, "MEDIUM", "Container has restarted repeatedly",
                f"Total restartCount across current container statuses: {restart_total}",
                f"Inspect logs and events for pod {name} in namespace {namespace}; use `--previous` to inspect the last terminated container."
            )

def analyze_events(events, findings, cluster, namespace_filter=None, max_events=30):
    items = events.get("items", [])
    items.sort(
        key=lambda event: (
            event.get("lastTimestamp") or event.get("eventTime")
            or event.get("metadata", {}).get("creationTimestamp", "")
        ),
        reverse=True,
    )
    seen_categories = set()
    emitted = 0
    interesting_reasons = {
        "FailedScheduling", "FailedMount", "FailedAttachVolume",
        "BackOff", "Unhealthy", "FailedCreate", "Failed",
    }

    # Pod image-pull findings are already summarized from container status.
    image_pull_pods = {
        (item["namespace"], item["resource"].removeprefix("Pod/"))
        for item in findings
        if item["issue"] == "Image pull failed"
    }

    for event in items:
        namespace = event.get("metadata", {}).get("namespace", "default")
        if namespace_filter and namespace != namespace_filter:
            continue
        reason = event.get("reason", "Unknown")
        message = (event.get("message") or "No event message provided.").replace("\n", " ").strip()
        involved = event.get("involvedObject", {}) or {}
        kind = involved.get("kind", "Object")
        name = involved.get("name", "unknown")

        if kind == "Pod" and (namespace, name) in image_pull_pods:
            continue
        if event.get("type") != "Warning" and reason not in interesting_reasons and reason != "BackendNotFound":
            continue

        # Collapse repeated events for the same resource and reason into one report item.
        category = reason
        if reason == "BackendNotFound" and "Service" in message and "not found" in message:
            category = "missing-service-backend"
        elif reason in ("Failed", "BackOff") and any(
            token in message.lower() for token in ("imagepull", "pulling image", "pull image", "image ")
        ):
            category = "image-pull"
        dedupe_key = (namespace, kind, name, category)
        if dedupe_key in seen_categories:
            continue
        seen_categories.add(dedupe_key)

        severity = "HIGH" if reason in {
            "FailedScheduling", "FailedMount", "FailedAttachVolume", "FailedCreate", "Failed"
        } or reason == "BackendNotFound" else "MEDIUM"

        if reason == "BackendNotFound" and "Service" in message and "not found" in message:
            issue = "Load balancer binding references a Service that was not found"
            action = (
                f"Check Services in namespace {namespace} with `kubectl get svc -n {namespace}`. "
                f"Then inspect TargetGroupBinding/{name} with `kubectl describe targetgroupbinding {name} -n {namespace}`. "
                "Confirm `spec.serviceRef.name` matches an existing Service. A running Pod does not guarantee that this Service exists."
            )
            evidence = concise_event_evidence([message]) or message
        else:
            issue = f"Kubernetes event needs investigation: {reason}"
            action = (
                f"Describe {kind}/{name} in namespace {namespace} and inspect its recent Events. "
                "Validate the underlying cause before changing resources."
            )
            evidence = concise_event_evidence([message]) or message

        add_finding(
            findings, cluster, namespace, f"{kind}/{name}", severity,
            issue, evidence, action
        )
        emitted += 1
        if emitted >= max_events:
            break

def analyze_nodes(nodes, findings, cluster):
    for node in nodes.get("items", []):
        name = node.get("metadata", {}).get("name", "unknown")
        for condition in node.get("status", {}).get("conditions", []) or []:
            kind = condition.get("type")
            status = condition.get("status")
            if kind == "Ready" and status != "True":
                add_finding(
                    findings, cluster, "-", f"Node/{name}", "CRITICAL", "Node is not Ready",
                    condition.get("message") or f"Ready condition is {status}",
                    f"Describe node {name}; inspect kubelet, networking, disk pressure, and node events."
                )
            elif kind in ("MemoryPressure", "DiskPressure", "PIDPressure") and status == "True":
                add_finding(
                    findings, cluster, "-", f"Node/{name}", "HIGH", f"Node {kind}",
                    condition.get("message") or f"{kind}=True",
                    f"Describe node {name}; check resource pressure and eviction events."
                )


def analyze_pvcs(pvcs, findings, cluster, namespace_filter=None):
    for pvc in pvcs.get("items", []):
        meta = pvc.get("metadata", {})
        namespace = meta.get("namespace", "default")
        if namespace_filter and namespace != namespace_filter:
            continue
        name = meta.get("name", "unknown")
        phase = pvc.get("status", {}).get("phase", "Unknown")
        if phase != "Bound":
            spec = pvc.get("spec", {}) or {}
            add_finding(
                findings, cluster, namespace, f"PVC/{name}", "HIGH", f"PVC is {phase}",
                f"storageClass={spec.get('storageClassName', '(default)')}; accessModes={spec.get('accessModes', [])}",
                f"Describe PVC {name} in namespace {namespace}; check StorageClass, provisioner, capacity, and events."
            )


def scan_cluster(kubeconfig, context, namespace, max_events):
    findings = []
    counts = {}
    warnings = []
    # Query only the selected namespace (also works with namespace-scoped RBAC);
    # fall back to all namespaces when none is selected. Nodes are cluster-scoped.
    scope = ["-n", namespace] if namespace else ["-A"]
    resources = [
        ("pods", ["get", "pods", *scope, "-o", "json"]),
        ("events", ["get", "events", *scope, "-o", "json"]),
        ("nodes", ["get", "nodes", "-o", "json"]),
        ("PVCs", ["get", "pvc", *scope, "-o", "json"]),
    ]
    data = {}
    with ThreadPoolExecutor(max_workers=4) as executor:
        future_map = {
            executor.submit(run_kubectl, kubeconfig, context, command): key
            for key, command in resources
        }
        for future in as_completed(future_map):
            key = future_map[future]
            try:
                data[key] = future.result()
                counts[key] = len(data[key].get("items", []))
            except RuntimeError as exc:
                err_low = str(exc).lower()
                if key == "nodes" and ("forbidden" in err_low or "unauthorized" in err_low):
                    data[key] = {"items": []}
                    counts[key] = "skipped (RBAC)"
                    warnings.append("Node checks skipped: insufficient cluster-wide RBAC permissions.")
                else:
                    raise

    # Enrich container waiting states with relevant pod event messages. The status
    # may only say "Back-off pulling image", while the event contains the useful
    # registry response such as "manifest not found" or "unauthorized".
    event_messages = {}
    for event in data["events"].get("items", []):
        involved = event.get("involvedObject", {}) or {}
        if involved.get("kind") != "Pod":
            continue
        event_namespace = event.get("metadata", {}).get("namespace", "default")
        if namespace and event_namespace != namespace:
            continue
        key = (event_namespace, involved.get("name", ""))
        message = (event.get("message") or "").strip()
        if message:
            event_messages.setdefault(key, []).append(message)

    for pod in data["pods"].get("items", []):
        meta = pod.get("metadata", {})
        key = (meta.get("namespace", "default"), meta.get("name", ""))
        selected_evidence = concise_event_evidence(event_messages.get(key, []))
        if selected_evidence:
            for container in pod.get("status", {}).get("containerStatuses", []) or []:
                waiting_state = (container.get("state", {}) or {}).get("waiting", {})
                if waiting_state and waiting_state.get("reason") in ("ErrImagePull", "ImagePullBackOff"):
                    current_message = (waiting_state.get("message") or "").strip()
                    waiting_state["message"] = " ".join(
                        part for part in (current_message, selected_evidence) if part
                    )

    analyze_pods(data["pods"], findings, context, namespace)
    analyze_events(data["events"], findings, context, namespace, max_events)
    analyze_nodes(data["nodes"], findings, context)
    analyze_pvcs(data["PVCs"], findings, context, namespace)
    return findings, counts, warnings


def make_report(findings, scan_summaries, config_dir, namespace):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# KubeTriage — Multi-cluster Incident Snapshot", "",
        f"- Generated: {now}",
        f"- Kubeconfig directory: `{config_dir}`",
        f"- Namespace filter: `{namespace or 'all namespaces'}`", "",
        "> Read-only heuristic diagnostics. Validate findings before taking action.", "",
        "## Scan summary", "",
        "| Context | Kubeconfig | Result | Resources scanned |",
        "|---|---|---|---|",
    ]
    for summary in scan_summaries:
        resources = ", ".join(f"{key}: {value}" for key, value in summary.get("counts", {}).items())
        result = summary.get("result", "OK")
        lines.append(f"| `{summary['context']}` | `{summary['file']}` | {result} | {resources or '—'} |")
        if summary.get("error"):
            lines.append(f"\n**Error for `{summary['context']}`:** {summary['error']}\n")
        for warn in summary.get("warnings", []):
            lines.append(f"\n> **Warning for `{summary['context']}`:** {warn}\n")

    lines += ["", "## Findings", "", "Related symptoms are grouped to reduce duplicate findings. Evidence is taken from Kubernetes state/events; likely causes are hypotheses to verify before changing resources.", ""]
    if not findings:
        lines.append("No findings matched the current checks. This does not guarantee cluster health.")
    else:
        severity_counts = Counter(item["severity"] for item in findings)
        lines.append(" | ".join(f"{level}: {severity_counts.get(level, 0)}" for level in SEVERITY_ORDER))
        lines.append("")
        for index, item in enumerate(sorted(findings, key=lambda x: (
            SEVERITY_ORDER.get(x["severity"], 99), x["cluster"], x["namespace"], x["resource"]
        )), 1):
            lines += [
                f"### {index}. [{item['severity']}] {item['issue']}",
                f"- **Cluster/context:** `{item['cluster']}`",
                f"- **Namespace/resource:** `{item['namespace']}/{item['resource']}`",
                f"- **Evidence:** {item['evidence']}",
                f"- **Suggested next step:** {item['action']}", "",
            ]
    lines += [
        "## Limitations", "",
        "- Context names may not uniquely identify physical clusters.",
        "- Contexts are scanned independently; unreachable or unauthorized contexts are reported as errors.",
        "- The scanner does not inspect application logs, metrics, cloud-provider APIs, or network packet flows.",
        "- It does not change cluster resources.", "",
    ]
    return "\n".join(lines)

DEFAULT_REPORT_DIR = Path(__file__).resolve().parent / "reports"


def get_contexts(config_dir: Path):
    """Discover every context in every YAML kubeconfig in the configured directory."""
    return discover_contexts(config_dir)


def get_namespaces(kubeconfig: Path, context: str) -> list[str]:
    """Fetch every namespace live from the selected Kubernetes context."""
    payload = run_kubectl(kubeconfig, context, ["get", "namespaces", "-o", "json"])
    return sorted(
        {item.get("metadata", {}).get("name", "") for item in payload.get("items", [])
         if item.get("metadata", {}).get("name")},
        key=str.casefold,
    )


def severity_counts(findings: list[dict]):
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        severity = finding.get("severity", "INFO")
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def run_cli(args):
    """Keep the original command-line workflow available alongside the UI."""
    config_dir = Path(args.config_dir).expanduser().resolve()
    if not ensure_kubectl():
        print("ERROR: kubectl was not found in PATH.", file=sys.stderr)
        return 2
    try:
        contexts = get_contexts(config_dir)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.list_contexts:
        if not contexts:
            print(f"No usable contexts found in {config_dir}")
            return 1
        for path, context in contexts:
            print(f"{context}\t{path}")
        return 0
    if not args.scan:
        print("Use --list-contexts or --scan CONTEXT (or --scan all).", file=sys.stderr)
        return 2
    selected = contexts if args.scan == "all" else [pair for pair in contexts if pair[1] == args.scan]
    if not selected:
        print(f"No matching context found for {args.scan!r} in {config_dir}", file=sys.stderr)
        return 2
    findings, summaries = [], []
    for kubeconfig, context in selected:
        summary = {"context": context, "file": kubeconfig.name}
        try:
            found, counts, scan_warnings = scan_cluster(kubeconfig, context, args.namespace, args.max_events)
            findings.extend(found)
            summary.update({"result": "OK", "counts": counts, "warnings": scan_warnings})
            print(f"[{context}] scanned: {counts}")
            for warn in scan_warnings:
                print(f"[{context}] WARNING: {warn}", file=sys.stderr)
        except RuntimeError as exc:
            summary.update({"result": "ERROR", "error": str(exc)})
            print(f"[{context}] ERROR: {exc}", file=sys.stderr)
        summaries.append(summary)
    report = make_report(findings, summaries, config_dir, args.namespace)
    if args.report:
        report_path = Path(args.report).expanduser()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report, encoding="utf-8")
        print(f"Report saved to {report_path.resolve()}")
    else:
        print(report)
    return 0 if any(item.get("result") == "OK" for item in summaries) else 1


def _validate_uploaded_kubeconfig(raw: bytes, display_name: str):
    """Validate a self-contained kubeconfig before handing it to kubectl.

    Uploaded kubeconfigs are untrusted input. Reject exec/auth-provider plugins and
    external credential/CA file paths because these can execute code or depend on
    files that do not exist on the server.
    """
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML is required for kubeconfig uploads. Install it with: python -m pip install pyyaml") from exc
    try:
        config = yaml.safe_load(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"{display_name}: invalid YAML: {exc}") from exc
    if not isinstance(config, dict) or not isinstance(config.get("clusters"), list) or not isinstance(config.get("contexts"), list):
        raise RuntimeError(f"{display_name}: this does not look like a Kubernetes kubeconfig.")

    errors = []
    for user_entry in config.get("users", []) or []:
        user = (user_entry or {}).get("user", {}) or {}
        user_name = (user_entry or {}).get("name", "unnamed user")
        if "exec" in user:
            errors.append(f"user {user_name!r} uses an exec credential plugin")
        if "auth-provider" in user:
            errors.append(f"user {user_name!r} uses an auth-provider plugin")
        for field in ("client-certificate", "client-key", "tokenFile"):
            if user.get(field):
                errors.append(f"user {user_name!r} references external file field {field!r}")

    for cluster_entry in config.get("clusters", []) or []:
        cluster = (cluster_entry or {}).get("cluster", {}) or {}
        cluster_name = (cluster_entry or {}).get("name", "unnamed cluster")
        if cluster.get("certificate-authority"):
            errors.append(f"cluster {cluster_name!r} references an external certificate-authority file")

    if errors:
        details = "; ".join(errors[:6])
        extra = " (and more)" if len(errors) > 6 else ""
        raise RuntimeError(
            f"{display_name}: this kubeconfig depends on local plugins or files that cannot safely be used by the hosted app: "
            f"{details}{extra}. Upload a self-contained kubeconfig with embedded certificate data or token credentials. "
            "KubeTriage deliberately does not execute uploaded credential plugins."
        )
    return config


def _write_uploaded_kubeconfigs(uploaded_files, destination: Path):
    """Write validated uploads to private temporary files and return their paths."""
    paths = []
    total_bytes = 0
    for index, uploaded in enumerate(uploaded_files, start=1):
        raw = uploaded.getvalue()
        total_bytes += len(raw)
        if len(raw) > 2 * 1024 * 1024:
            raise RuntimeError(f"{uploaded.name}: file exceeds the 2 MiB upload limit.")
        if total_bytes > 10 * 1024 * 1024:
            raise RuntimeError("Combined kubeconfig uploads exceed the 10 MiB limit.")
        _validate_uploaded_kubeconfig(raw, uploaded.name)
        target = destination / f"uploaded-kubeconfig-{index:03d}.yaml"
        target.write_bytes(raw)
        try:
            target.chmod(0o600)
        except OSError:
            pass
        paths.append(target)
    if not paths:
        raise RuntimeError("Upload at least one kubeconfig YAML file to continue.")
    return paths


def _cached_contexts(st, config_dir_str: str):
    @st.cache_data(ttl=60, show_spinner=False)
    def _load(path_str: str):
        return [(str(p), c) for p, c in get_contexts(Path(path_str))]
    return [(Path(p), c) for p, c in _load(config_dir_str)]


def _cached_namespaces(st, kubeconfig_str: str, context: str):
    @st.cache_data(ttl=60, show_spinner=False)
    def _load(kc_str: str, ctx: str):
        return get_namespaces(Path(kc_str), ctx)
    return _load(kubeconfig_str, context)


def _render_dashboard(st, config_dir: Path, source_id: str, source_label: str, max_events: int):
    """Render cluster selection and scan results below the single app header."""

    with st.spinner("Checking for kubectl (downloading it on first use)…"):
        kubectl_ok = ensure_kubectl()
    if not kubectl_ok:
        st.error("`kubectl` was not found and could not be downloaded automatically (no outbound access to dl.k8s.io, or unsupported platform). Install kubectl on the server.")
        return
    try:
        contexts = _cached_contexts(st, str(config_dir))
    except RuntimeError as exc:
        st.error(str(exc))
        return
    if not contexts:
        st.warning("No usable contexts were found in the selected kubeconfig source.")
        return

    context_map = {f"{context}  ·  {path.name}": (path, context) for path, context in contexts}
    # Both primary selectors use the same 5:2 grid so their input widths align.
    cluster_col, cluster_side_col = st.columns([5, 2], vertical_alignment="bottom")
    with cluster_col:
        selected_label = st.selectbox(
            "1. Select cluster / context", list(context_map),
            help="Contexts are discovered from the kubeconfig files you selected.",
            key=f"cluster_selection::{source_id}",
        )
    kubeconfig, context = context_map[selected_label]
    with cluster_side_col:
        st.caption(f"Selected context: `{context}`")

    namespace_key = f"namespace_selection::{source_id}::{context}::{kubeconfig.name}"
    try:
        namespaces = _cached_namespaces(st, str(kubeconfig), context)
    except RuntimeError as exc:
        st.error(f"Could not retrieve namespaces from `{context}`. Check connectivity, authentication, and RBAC. No stale namespace list will be shown.\n\n{exc}")
        return
    if not namespaces:
        st.warning(f"The API returned no namespaces for context `{context}`.")
        return

    options = ["All namespaces"] + namespaces
    current = st.session_state.get(namespace_key, "All namespaces")
    if current not in options:
        current = "All namespaces"
    ns_col, namespace_side_col = st.columns([5, 2], vertical_alignment="bottom")
    with ns_col:
        namespace = st.selectbox(
            "2. Select namespace", options, index=options.index(current), key=namespace_key,
            help=f"All {len(namespaces)} namespaces returned by the selected cluster API are listed, plus All namespaces.",
        )
    with namespace_side_col:
        refresh = st.button("↻ Refresh namespaces", use_container_width=True, key=f"refresh::{source_id}::{context}")
    if refresh:
        st.cache_data.clear()
        try:
            namespaces = _cached_namespaces(st, str(kubeconfig), context)
            options = ["All namespaces"] + namespaces
            if st.session_state.get(namespace_key) not in options:
                st.session_state[namespace_key] = "All namespaces"
            st.success(f"Refreshed: {len(namespaces)} namespace(s) found.")
            st.rerun()
        except RuntimeError as exc:
            st.error(f"Namespace refresh failed: {exc}")
            return

    namespace_filter = None if namespace == "All namespaces" else namespace
    st.caption(f"**Scope:** `{context}` · `{kubeconfig.name}` · `{namespace}` · {len(namespaces)} namespaces discovered")
    run_scan = st.button("▶ Run incident scan", type="primary", use_container_width=True)

    if run_scan:
        summary = {"context": context, "file": kubeconfig.name}
        progress = st.progress(0, text="Starting read-only scan…")
        try:
            progress.progress(20, text="Reading pods, events, nodes, and PVCs in parallel…")
            findings, counts, scan_warnings = scan_cluster(kubeconfig, context, namespace_filter, max(1, int(max_events)))
            summary.update({"result": "OK", "counts": counts, "warnings": scan_warnings})
            summaries = [summary]
            progress.progress(100, text="Scan complete")
        except RuntimeError as exc:
            summary.update({"result": "ERROR", "error": str(exc)})
            summaries = [summary]
            findings = []
            progress.progress(100, text="Scan failed")
        st.session_state["last_scan"] = {
            "source_id": source_id, "source_label": source_label,
            "context": context, "kubeconfig_name": kubeconfig.name,
            "namespace": namespace_filter, "findings": findings, "summaries": summaries,
            "config_dir": source_label,
        }

    result = st.session_state.get("last_scan")
    if not result:
        st.markdown("### Ready to scan")
        st.caption("Choose a cluster and namespace, then run the scan. Namespace choices are loaded live from the selected cluster.")
        return
    if (result.get("source_id") != source_id or result["context"] != context
            or result.get("kubeconfig_name") != kubeconfig.name or result["namespace"] != namespace_filter):
        st.warning("Your selection or kubeconfig source has changed. Run a new scan to display results for the current scope.")
        return
    errors = [item for item in result["summaries"] if item.get("result") == "ERROR"]
    if errors:
        for item in errors:
            st.error(f"Scan failed for `{item['context']}`: {item.get('error', 'Unknown error')}")
        return

    findings = result["findings"]
    summary = result["summaries"][0]
    for warn in summary.get("warnings", []):
        st.warning(warn, icon="⚠️")

    st.divider()
    counts = severity_counts(findings)
    crit_high = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Findings", len(findings))
    m2.metric("Critical / High", crit_high)
    m3.metric("Pods Scanned", summary["counts"].get("pods", 0))
    m4.metric("Nodes / PVCs", f"{summary['counts'].get('nodes', 0)} / {summary['counts'].get('PVCs', 0)}")

    with st.expander("Scan overview & severity breakdown", expanded=False):
        ov_col, sev_col = st.columns(2)
        with ov_col:
            overview = [
                {"Resource type": "Pods", "Count": str(summary["counts"].get("pods", 0))},
                {"Resource type": "Events", "Count": str(summary["counts"].get("events", 0))},
                {"Resource type": "Nodes (cluster-wide)", "Count": str(summary["counts"].get("nodes", 0))},
                {"Resource type": "Persistent volume claims", "Count": str(summary["counts"].get("PVCs", 0))},
            ]
            st.dataframe(overview, hide_index=True, use_container_width=True)
        with sev_col:
            severity_rows = [{"Severity": severity, "Findings": counts[severity], "Priority": "Immediate attention" if severity == "CRITICAL" else "High priority" if severity == "HIGH" else "Review" if severity == "MEDIUM" else "Monitor" if severity == "LOW" else "Informational"} for severity in SEVERITY_ORDER]
            st.dataframe(severity_rows, hide_index=True, use_container_width=True,
                         column_config={"Severity": st.column_config.TextColumn("Severity"), "Findings": st.column_config.NumberColumn("Findings", format="%d")})

    st.subheader(f"Findings · {len(findings)}")
    if not findings:
        st.success("No findings matched the current checks. This does not guarantee cluster health.")
    else:
        ordered = sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "INFO"), 99), item.get("namespace", "-"), item.get("resource", "-")))
        filter_col, search_col = st.columns([2, 2])
        with filter_col:
            severity_filter = st.multiselect("Filter by severity", list(SEVERITY_ORDER), default=[s for s in SEVERITY_ORDER if counts[s] > 0])
        with search_col:
            search = st.text_input("Search findings", placeholder="Issue, namespace, resource…")
        visible = [item for item in ordered if item.get("severity") in severity_filter and search.casefold() in " ".join(str(item.get(k, "")) for k in ("issue", "namespace", "resource", "evidence", "action")).casefold()]
        st.caption(f"Showing {len(visible)} of {len(findings)} findings")
        for item in visible:
            sev = item.get("severity", "INFO")
            with st.container(border=True):
                head_col, sev_col = st.columns([6, 1.2])
                with head_col:
                    st.markdown(f"**{item.get('issue', 'Finding')}**")
                    st.caption(f"{item.get('namespace', '-')}/{item.get('resource', '-')} · context: {item.get('cluster', context)}")
                with sev_col:
                    st.markdown(f'<span class="kt-badge kt-badge-{sev}">{sev}</span>', unsafe_allow_html=True)
                with st.expander("Evidence and recommended next steps", expanded=(sev in ("CRITICAL", "HIGH"))):
                    st.markdown("**Observed evidence**")
                    st.code(str(item.get("evidence", "No evidence provided")), language=None)
                    st.markdown("**Recommended investigation**")
                    st.write(item.get("action", "Validate the resource and its recent events."))

    report = make_report(findings, result["summaries"], result["config_dir"], result["namespace"])
    json_report = json.dumps(
        {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "context": context,
            "namespace": namespace_filter or "all",
            "summary": summary,
            "findings": findings,
        },
        indent=2,
    )
    st.divider()
    base_name = f"kubetriage-{context}-{namespace_filter or 'all-namespaces'}"
    dl_md, dl_json = st.columns(2)
    with dl_md:
        st.download_button("⬇ Download Markdown report", data=report, file_name=f"{base_name}.md",
                           mime="text/markdown", use_container_width=True)
    with dl_json:
        st.download_button("⬇ Download JSON report", data=json_report, file_name=f"{base_name}.json",
                           mime="application/json", use_container_width=True)
    st.caption("Heuristic diagnostics only. Validate findings before taking action. No cluster resources were changed.")


def main():
    import streamlit as st

    st.set_page_config(page_title="KubeTriage", page_icon="🩺", layout="wide")
    st.markdown("""
    <style>
      .block-container {padding-top: 1.7rem; padding-bottom: 2.5rem; max-width: 1500px;}
      [data-testid="stMetric"] {background: rgba(128,128,128,.08); border: 1px solid rgba(128,128,128,.22); padding: 14px 16px; border-radius: 12px;}
      div[data-testid="stExpander"] {border-radius: 10px; border: 1px solid rgba(128,128,128,.25);}
      .kt-subtitle {color: #9aa4b2; margin-top: -12px; margin-bottom: 18px;}
      div[data-testid="stDataFrame"] {border: 1px solid rgba(128,128,128,.2); border-radius: 8px; overflow: hidden;}
      .kt-badge {display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; letter-spacing: 0.04em;}
      .kt-badge-CRITICAL {background: rgba(239,68,68,.18); color: #ef4444; border: 1px solid rgba(239,68,68,.4);}
      .kt-badge-HIGH {background: rgba(249,115,22,.18); color: #f97316; border: 1px solid rgba(249,115,22,.4);}
      .kt-badge-MEDIUM {background: rgba(234,179,8,.18); color: #eab308; border: 1px solid rgba(234,179,8,.4);}
      .kt-badge-LOW {background: rgba(59,130,246,.18); color: #3b82f6; border: 1px solid rgba(59,130,246,.4);}
      .kt-badge-INFO {background: rgba(148,163,184,.18); color: #94a3b8; border: 1px solid rgba(148,163,184,.4);}
    </style>
    """, unsafe_allow_html=True)

    with st.sidebar:
        st.title("⚙️ Configuration")
        source_mode = st.radio("Kubeconfig source", ["Upload kubeconfig", "Use local directory"], index=0,
                               help="Upload one or more self-contained kubeconfig YAML files, or use a local directory when running KubeTriage on your own machine.")
        uploads = []
        config_dir_text = ""
        if source_mode == "Upload kubeconfig":
            uploads = st.file_uploader("Upload kubeconfig YAML file(s)", type=["yaml", "yml"], accept_multiple_files=True,
                                       help="Files are used temporarily for this Streamlit session. Upload only kubeconfigs you are authorized to use.") or []
            st.warning("Security: uploaded kubeconfigs contain cluster credentials and are sent to the server running this app. Use only over HTTPS on a trusted, access-controlled deployment. Exec plugins and external credential files are rejected.", icon="🔐")
        else:
            config_dir_text = st.text_input("Kubeconfig directory", value=os.environ.get("KUBETRIAGE_CONFIG_DIR", str(DEFAULT_CONFIG_DIR)),
                                            help="Directory containing YAML kubeconfig files on the machine running KubeTriage.")
        max_events = st.number_input("Maximum event findings", min_value=1, max_value=200, value=30, step=1,
                                     help="Caps the number of distinct event-based findings per scan; pod, node, and PVC checks remain independent.")
        with st.expander("What does this setting do?", expanded=False):
            st.write("Maximum event findings limits noisy/repeated event-based findings so one scan stays readable.")
        st.divider()
        st.markdown("**Scan safeguards**")
        st.caption("✓ Read-only Kubernetes API queries")
        st.caption("✓ No resource changes or deletions")
        st.caption("✓ Namespace list fetched live from selected cluster")

    st.title("🩺 KubeTriage")
    st.markdown('<div class="kt-subtitle">Kubernetes incident triage · multi-cluster · read-only</div>', unsafe_allow_html=True)
    st.info("Select a cluster and namespace to inspect pod health, warning events, node conditions, and persistent volume claims. KubeTriage does not modify cluster resources.", icon="🛡️")

    if source_mode == "Upload kubeconfig":
        if not uploads:
            st.markdown("### Connect your cluster")
            st.caption("Upload one or more kubeconfig YAML files in the sidebar to discover their contexts and namespaces.")
            return
        # Fingerprint content for stable session-state identity; never use user filenames as paths.
        digest = hashlib.sha256()
        for upload in uploads:
            digest.update(upload.name.encode("utf-8", errors="replace"))
            digest.update(upload.getvalue())
        source_id = "upload-" + digest.hexdigest()[:16]
        source_label = "uploaded kubeconfigs (temporary files; not intentionally persisted)"
        try:
            with tempfile.TemporaryDirectory(prefix="kubetriage-upload-") as temp_dir:
                config_dir = Path(temp_dir)
                _write_uploaded_kubeconfigs(uploads, config_dir)
                _render_dashboard(st, config_dir, source_id, source_label, int(max_events))
        except RuntimeError as exc:
            st.error(f"Could not use uploaded kubeconfig: {exc}")
        return

    config_dir = Path(config_dir_text).expanduser().resolve()
    if not config_dir.is_dir():
        st.error(f"Kubeconfig directory does not exist: `{config_dir}`")
        return
    source_id = "local-" + hashlib.sha256(str(config_dir).encode()).hexdigest()[:16]
    _render_dashboard(st, config_dir, source_id, str(config_dir), int(max_events))


def build_cli_parser():
    parser = argparse.ArgumentParser(description="KubeTriage read-only Kubernetes incident triage")
    parser.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR), help="Directory containing YAML kubeconfig files")
    parser.add_argument("--list-contexts", action="store_true", help="List discovered contexts")
    parser.add_argument("--scan", help="Context name to scan, or 'all' to scan all discovered contexts")
    parser.add_argument("--namespace", help="Limit findings to one namespace; omit to scan all namespaces")
    parser.add_argument("--report", help="Write Markdown report to this path")
    parser.add_argument("--max-events", type=int, default=30, help="Maximum distinct event findings per cluster")
    return parser


if __name__ == "__main__":
    # Streamlit runs this file without CLI flags. Normal Python invocation keeps CLI mode.
    if any(arg in sys.argv[1:] for arg in ("--scan", "--list-contexts", "--help")):
        cli_args = build_cli_parser().parse_args()
        raise SystemExit(run_cli(cli_args))
    main()
