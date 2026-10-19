#!/usr/bin/env python3
"""
KubeTriage: multi-cluster, read-only Kubernetes triage CLI.

Python 3.9+; requires kubectl and valid credentials for each kubeconfig.

Default kubeconfig directory:
  ~/Downloads/Duplo Kube Configs

Examples:
  python3 kubetriage.py --list-contexts
  python3 kubetriage.py --scan all --report reports/all-clusters.md
  python3 kubetriage.py --scan duploinfra-dev --report reports/dev.md
  python3 kubetriage.py --config-dir "$HOME/.kube" --scan all

The scanner explicitly supplies --kubeconfig and --context for every command.
It only performs kubectl get/config view commands; it never mutates resources.
"""

import argparse
import json
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CONFIG_DIR = Path.home() / "Downloads" / "Duplo Kube Configs"
CONFIG_EXTENSIONS = {".yaml", ".yml"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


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
        container_statuses = status.get("containerStatuses", []) or []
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
        else:
            issue = f"Kubernetes event needs investigation: {reason}"
            action = (
                f"Describe {kind}/{name} in namespace {namespace} and inspect its recent Events. "
                "Validate the underlying cause before changing resources."
            )

        add_finding(
            findings, cluster, namespace, f"{kind}/{name}", severity,
            issue, message, action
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
    resources = [
        ("pods", ["get", "pods", "-A", "-o", "json"]),
        ("events", ["get", "events", "-A", "-o", "json"]),
        ("nodes", ["get", "nodes", "-o", "json"]),
        ("PVCs", ["get", "pvc", "-A", "-o", "json"]),
    ]
    data = {}
    for key, command in resources:
        data[key] = run_kubectl(kubeconfig, context, command)
        counts[key] = len(data[key].get("items", []))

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
        extra = " ".join(event_messages.get(key, []))
        if extra:
            for container in pod.get("status", {}).get("containerStatuses", []) or []:
                waiting_state = (container.get("state", {}) or {}).get("waiting", {})
                if waiting_state and waiting_state.get("reason") in ("ErrImagePull", "ImagePullBackOff"):
                    waiting_state["message"] = (waiting_state.get("message", "") + " " + extra).strip()

    analyze_pods(data["pods"], findings, context, namespace)
    analyze_events(data["events"], findings, context, namespace, max_events)
    analyze_nodes(data["nodes"], findings, context)
    analyze_pvcs(data["PVCs"], findings, context, namespace)
    return findings, counts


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

    lines += ["", "## Findings", "", "Findings are grouped by likely problem to reduce duplicate symptoms. Severity is a triage hint, not proof of root cause.", ""]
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


def main():
    parser = argparse.ArgumentParser(description="Read-only multi-cluster Kubernetes triage.")
    parser.add_argument(
        "--config-dir", default=str(DEFAULT_CONFIG_DIR),
        help=f"Directory containing kubeconfig YAML files (default: {DEFAULT_CONFIG_DIR})"
    )
    parser.add_argument(
        "--scan", default="all",
        help="Context name to scan, or 'all' to scan every discovered context (default: all)"
    )
    parser.add_argument("--list-contexts", action="store_true", help="List discovered kubeconfig/context pairs and exit.")
    parser.add_argument("--namespace", help="Filter findings to a namespace.")
    parser.add_argument("--report", help="Write consolidated Markdown report to this path.")
    parser.add_argument("--max-events", type=int, default=30, help="Max distinct warning events per context (default: 30).")
    args = parser.parse_args()

    if not shutil.which("kubectl"):
        print("ERROR: kubectl was not found in PATH.", file=sys.stderr)
        return 2

    config_dir = Path(args.config_dir).expanduser().resolve()
    try:
        pairs = discover_contexts(config_dir)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not pairs:
        print(f"No contexts found in YAML files under: {config_dir}", file=sys.stderr)
        return 2

    if args.list_contexts:
        print(f"Discovered contexts in {config_dir}:")
        for file_path, context in pairs:
            print(f"- {context}  [file: {file_path.name}]")
        return 0

    if args.scan.lower() != "all":
        pairs = [(path, context) for path, context in pairs if context == args.scan]
        if not pairs:
            print(f"ERROR: Context '{args.scan}' was not found in {config_dir}.", file=sys.stderr)
            print("Run: python3 kubetriage.py --list-contexts", file=sys.stderr)
            return 2

    findings = []
    summaries = []
    print(f"KubeTriage — scanning {len(pairs)} context(s)")
    print(f"Config directory: {config_dir}")
    print(f"Namespace filter: {args.namespace or 'all namespaces'}")
    print()

    for kubeconfig, context in pairs:
        print(f"[SCAN] {context} ({kubeconfig.name})")
        summary = {"context": context, "file": kubeconfig.name}
        try:
            cluster_findings, counts = scan_cluster(
                kubeconfig, context, args.namespace, max(1, args.max_events)
            )
            findings.extend(cluster_findings)
            summary.update({"result": "OK", "counts": counts})
            print(f"       OK — {counts}; findings={len(cluster_findings)}")
        except RuntimeError as exc:
            summary.update({"result": "ERROR", "error": str(exc)})
            print(f"       ERROR — {exc}", file=sys.stderr)
        summaries.append(summary)

    print()
    successful = sum(1 for s in summaries if s["result"] == "OK")
    failed = sum(1 for s in summaries if s["result"] == "ERROR")
    print(f"Scan complete: {successful} cluster(s) scanned successfully; {failed} failed; {len(findings)} finding(s).")

    ordered_findings = sorted(findings, key=lambda x: (
        SEVERITY_ORDER.get(x["severity"], 99), x["cluster"], x["namespace"], x["resource"]
    ))
    if not ordered_findings:
        print("Summary: No issues matched the current checks. This does not guarantee the cluster is healthy.")
    else:
        print("SUMMARY — what needs attention")
        for item in ordered_findings:
            print(f"- [{item['severity']}] Cluster: {item['cluster']} | Namespace: {item['namespace']}")
            print(f"  Resource: {item['resource']}")
            print(f"  Meaning: {item['issue']}")
            print(f"  Evidence: {item['evidence']}")
            print(f"  What to check: {item['action']}")
            print()

    if args.report:
        report_path = Path(args.report).expanduser()
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(
                make_report(findings, summaries, config_dir, args.namespace),
                encoding="utf-8"
            )
            print(f"\nMarkdown report written to: {report_path.resolve()}")
        except OSError as exc:
            print(f"ERROR: Could not write report: {exc}", file=sys.stderr)
            return 2

    # Return nonzero if any context could not be scanned, useful for automation.
    return 1 if any(s["result"] == "ERROR" for s in summaries) else 0


if __name__ == "__main__":
    raise SystemExit(main())
