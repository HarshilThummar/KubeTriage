#!/usr/bin/env python3
# KubeTriage: read-only multi-cluster Kubernetes incident triage.
# Streamlit UI: streamlit run KubeTriage.py
# CLI mode: python3 KubeTriage.py --scan CONTEXT --namespace NAMESPACE --report reports/report.md

import argparse
import atexit
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
import kt_actions
import kt_deprecations
import kt_export
import kt_insights
import kt_netguard
import kt_notify
import kt_posture
import kt_store
import kt_ui

DEFAULT_CONFIG_DIR = Path.home() / ".kube"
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
    bin_dir = kubectl_cache_dir()
    target = bin_dir / "kubectl"
    if not _cache_trusted(bin_dir, target):
        try:
            bin_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not _dir_trusted(bin_dir):
                print(f"WARNING: refusing to use kubectl cache {bin_dir}: not owned by you or writable by others",
                      file=sys.stderr)
                return False
            for stale in (target, _digest_file(target)):
                try:
                    stale.unlink()
                except OSError:
                    pass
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
            tmp.chmod(0o700)
            tmp.replace(target)
            _digest_file(target).write_text(hashlib.sha256(data).hexdigest(), encoding="utf-8")
        except Exception as exc:
            print(f"WARNING: could not download kubectl: {exc}", file=sys.stderr)
            return False
    os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
    return bool(shutil.which("kubectl"))


def kubectl_cache_dir():
    """Per-user cache (not the shared system temp dir, where another user could plant a binary)."""
    override = os.environ.get("KUBETRIAGE_BIN_DIR")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "kubetriage" / "bin"


def _digest_file(target):
    return target.with_name(target.name + ".sha256")


def _dir_trusted(path):
    """True if `path` is a directory owned by the current user and not group/world writable."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    return not (st.st_mode & 0o022)


def _cache_trusted(bin_dir, target):
    """A cached kubectl is reused only if its directory is private to us and it still matches the
    SHA-256 recorded when it was downloaded and verified."""
    try:
        if not target.is_file() or not _dir_trusted(bin_dir) or os.stat(target).st_mode & 0o022:
            return False
        recorded = _digest_file(target).read_text(encoding="utf-8").strip()
        return hashlib.sha256(target.read_bytes()).hexdigest() == recorded
    except OSError:
        return False


def kubectl_timeout():
    try:
        value = int(os.environ.get("KUBETRIAGE_KUBECTL_TIMEOUT", "") or 45)
    except ValueError:
        value = 45
    return max(5, min(value, 3600))


def run_command(command, timeout=None):
    timeout = timeout or kubectl_timeout()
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
    """Return (kubeconfig path, context name) pairs for kubeconfig files (*.yaml, *.yml, or a file named `config`)."""
    if not config_dir.is_dir():
        raise RuntimeError(f"Kubeconfig directory does not exist: {config_dir}")

    pairs = []
    files = sorted(
        p for p in config_dir.iterdir()
        if p.is_file() and (p.suffix.lower() in CONFIG_EXTENSIONS or p.name == "config")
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


def add_finding(findings, cluster, namespace, resource, severity, issue, evidence, action, extra=None):
    finding = {
        "cluster": cluster,
        "severity": severity,
        "namespace": namespace or "-",
        "resource": resource or "-",
        "issue": issue,
        "evidence": evidence,
        "action": action,
    }
    if extra:
        finding.update(extra)
    findings.append(finding)


_AUTH_HEADER = re.compile(r"(?i)(authorization[\"']?\s*[=:]\s*[\"']?)(?:(?:basic|bearer|token|digest|negotiate)\s+)?[^\s\"',;]+")
_SECRET_KEY = r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|credential)"
_SECRET_QUOTED = re.compile(r"(?i)(" + _SECRET_KEY + r"[\"']?\s*[=:]\s*)(?:\"[^\"\n]*\"|'[^'\n]*')")
_SECRET_KV = re.compile(r"(?i)(" + _SECRET_KEY + r"[\"']?\s*[=:]\s*)([^\r\n,;\"'}]*[^\s,;\"'}])")
_BEARER = re.compile(r"(?i)bearer\s+[a-z0-9\-._~+/]+=*")
_AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")


def _mask_kv(match):
    prefix, value = match.group(1), match.group(2)
    if prefix.rstrip().endswith("="):  # key=value pairs: only the first word is the value
        _, space, rest = value.partition(" ")
        return prefix + "***" + space + rest
    return prefix + "***"  # `key: value` - mask everything up to the end of the value


def mask_secrets(text):
    text = _AUTH_HEADER.sub(lambda m: m.group(1) + "***", text)
    text = _BEARER.sub("Bearer ***", text)
    text = _SECRET_QUOTED.sub(lambda m: m.group(1) + '"***"', text)
    text = _SECRET_KV.sub(_mask_kv, text)
    return _AWS_KEY.sub("AKIA****************", text)


def _parse_ts(value):
    try:
        return datetime.fromisoformat((value or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def _ago(ts):
    if ts is None:
        return "at an unknown time"
    secs = int((datetime.now(timezone.utc) - ts).total_seconds())
    if secs < 90:
        return f"{max(secs, 0)}s ago"
    if secs < 5400:
        return f"{secs // 60}m ago"
    if secs < 172800:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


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


TRANSIENT_WAIT_REASONS = {"ContainerCreating", "PodInitializing"}
PENDING_GRACE_SECONDS = 300  # a Pending pod that is not unschedulable is only reported after this long


def _pending_too_long(meta, now=None):
    created = _parse_ts(meta.get("creationTimestamp"))
    if not created:
        return True
    return ((now or datetime.now(timezone.utc)) - created).total_seconds() >= PENDING_GRACE_SECONDS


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
            if waiting_state.get("reason") and waiting_state["reason"] not in TRANSIENT_WAIT_REASONS:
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
            if phase in ("Failed", "Unknown"):
                why = status.get("reason") or phase
                add_finding(
                    findings, cluster, namespace, resource, "HIGH" if phase == "Failed" else "MEDIUM",
                    f"Pod is in {phase} phase ({why})",
                    status.get("message") or f"Pod phase is {phase}; reason: {why}.",
                    f"Run `kubectl describe pod {name} -n {namespace}`. Failed or evicted pods are not restarted; "
                    "fix the cause (node pressure, quotas, errors) and delete the stale pod once understood.")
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
                elif _pending_too_long(meta):
                    add_finding(
                        findings, cluster, namespace, resource, "HIGH", "Pod is not running yet",
                        f"Pod phase is Pending for over {PENDING_GRACE_SECONDS // 60} minutes and no image-pull failure was detected in container status.",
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
                add_finding(findings, cluster, namespace, resource, severity, issue, evidence, action,
                            extra={"container": item["container"]})

        if oom_containers:
            add_finding(
                findings, cluster, namespace, resource, "HIGH", "Container was terminated for using too much memory",
                "OOMKilled was recorded for: " + ", ".join(sorted(set(oom_containers))),
                "Check container memory requests/limits and actual usage; inspect previous logs and memory metrics.",
                extra={"container": sorted(set(oom_containers))[0]},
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


def analyze_deployments(deployments, findings, cluster):
    for dep in deployments.get("items", []):
        meta = dep.get("metadata", {})
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        desired = (dep.get("spec") or {}).get("replicas")
        desired = 1 if desired is None else desired
        if desired == 0:
            continue
        status = dep.get("status") or {}
        available = status.get("availableReplicas") or 0
        conds = {c.get("type"): c for c in status.get("conditions") or []}
        progressing = conds.get("Progressing") or {}
        resource = f"Deployment/{name}"
        if progressing.get("reason") == "ProgressDeadlineExceeded":
            add_finding(findings, cluster, ns, resource, "HIGH", "Deployment rollout is stuck",
                        progressing.get("message") or "ProgressDeadlineExceeded",
                        f"Run `kubectl rollout status deployment/{name} -n {ns}` and `kubectl describe deployment {name} -n {ns}`; "
                        f"if the new revision is bad, consider `kubectl rollout undo deployment/{name} -n {ns}` after confirming.")
        elif available == 0:
            add_finding(findings, cluster, ns, resource, "CRITICAL", "Deployment has no available replicas",
                        f"0 of {desired} desired replicas are available.",
                        f"Run `kubectl describe deployment {name} -n {ns}` and inspect its pods with `kubectl get pods -n {ns}`.")
        elif available < desired:
            add_finding(findings, cluster, ns, resource, "MEDIUM", "Deployment is below desired replicas",
                        f"{available} of {desired} desired replicas are available.",
                        f"Run `kubectl describe deployment {name} -n {ns}` and check pod events for the missing replicas.")


def analyze_services(services, endpoints, findings, cluster):
    if not endpoints.get("items"):
        return  # endpoints unavailable: avoid false positives
    ready = set()
    for ep in endpoints["items"]:
        meta = ep.get("metadata", {})
        if any(sub.get("addresses") for sub in ep.get("subsets") or []):
            ready.add((meta.get("namespace", "default"), meta.get("name")))
    for svc in services.get("items", []):
        meta, spec = svc.get("metadata", {}), svc.get("spec") or {}
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        if spec.get("type") == "ExternalName" or not spec.get("selector"):
            continue
        if (ns, name) in ready:
            continue
        selector = ",".join(f"{k}={v}" for k, v in spec["selector"].items())
        add_finding(findings, cluster, ns, f"Service/{name}", "HIGH", "Service has no ready endpoints",
                    f"Selector {selector} matches no Ready pods, so traffic to this Service fails.",
                    f"Run `kubectl get endpoints {name} -n {ns}` and `kubectl get pods -n {ns} --show-labels`; compare labels with the selector and check pod readiness.")


def analyze_ingresses(ingresses, services, findings, cluster):
    if not services.get("items"):
        return
    known = {(s.get("metadata", {}).get("namespace", "default"), s.get("metadata", {}).get("name")) for s in services["items"]}
    for ing in ingresses.get("items", []):
        meta, spec = ing.get("metadata", {}), ing.get("spec") or {}
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        names = set()
        default = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
        if default:
            names.add(default)
        for rule in spec.get("rules") or []:
            for path in ((rule.get("http") or {}).get("paths") or []):
                svc = ((path.get("backend") or {}).get("service") or {}).get("name")
                if svc:
                    names.add(svc)
        missing = sorted(n for n in names if (ns, n) not in known)
        if missing:
            add_finding(findings, cluster, ns, f"Ingress/{name}", "HIGH", "Ingress references a missing Service",
                        "Backend Service not found: " + ", ".join(missing),
                        f"Run `kubectl describe ingress {name} -n {ns}`; fix the backend name or create the Service.")


def analyze_hpas(hpas, findings, cluster):
    for hpa in hpas.get("items", []):
        meta, spec, status = hpa.get("metadata", {}), hpa.get("spec") or {}, hpa.get("status") or {}
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        conds = {c.get("type"): c for c in status.get("conditions") or []}
        active, limited = conds.get("ScalingActive"), conds.get("ScalingLimited")
        if active and active.get("status") == "False":
            add_finding(findings, cluster, ns, f"HorizontalPodAutoscaler/{name}", "MEDIUM", "HPA cannot compute scaling metrics",
                        active.get("message") or active.get("reason") or "ScalingActive is False",
                        f"Run `kubectl describe hpa {name} -n {ns}`; verify metrics-server and resource requests on the target pods.")
        current, maximum = status.get("currentReplicas"), spec.get("maxReplicas")
        if current is not None and maximum and current >= maximum and limited and limited.get("status") == "True":
            add_finding(findings, cluster, ns, f"HorizontalPodAutoscaler/{name}", "MEDIUM", "HPA is pinned at max replicas",
                        f"{current} of max {maximum} replicas; demand may exceed capacity.",
                        f"Review load and consider raising maxReplicas: `kubectl describe hpa {name} -n {ns}`.")


def analyze_jobs(jobs, findings, cluster):
    for job in jobs.get("items", []):
        meta, status = job.get("metadata", {}), job.get("status") or {}
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        failed = next((c for c in status.get("conditions") or [] if c.get("type") == "Failed" and c.get("status") == "True"), None)
        if failed:
            add_finding(findings, cluster, ns, f"Job/{name}", "MEDIUM", "Job failed",
                        f"{failed.get('reason', 'Failed')}: {failed.get('message', '')}".strip(),
                        f"Run `kubectl describe job {name} -n {ns}` and `kubectl logs job/{name} -n {ns}`.")


def analyze_pdbs(pdbs, findings, cluster):
    for pdb in pdbs.get("items", []):
        meta, status = pdb.get("metadata", {}), pdb.get("status") or {}
        ns, name = meta.get("namespace", "default"), meta.get("name", "unknown")
        if status.get("expectedPods", 0) > 0 and status.get("disruptionsAllowed", 1) == 0:
            add_finding(findings, cluster, ns, f"PodDisruptionBudget/{name}", "LOW", "PodDisruptionBudget allows no disruptions",
                        f"currentHealthy={status.get('currentHealthy')}, desiredHealthy={status.get('desiredHealthy')}.",
                        "Node drains and upgrades touching these pods will block; check pod health or relax the budget.")


REQUIRED_RESOURCES = {"pods", "events", "nodes", "PVCs"}
OPTIONAL_RESOURCES = [
    # (key, kubectl resource, shown in resource counts)
    ("deployments", "deployments", True),
    ("replicasets", "replicasets", False),
    ("services", "services", True),
    ("endpoints", "endpoints", False),
    ("ingresses", "ingress", True),
    ("HPAs", "hpa", True),
    ("jobs", "jobs", True),
    ("PDBs", "pdb", True),
]
# Fetched only with posture checks on, for removed-API detection: (key, kubectl resource, namespaced)
POSTURE_RESOURCES = [
    ("daemonsets", "daemonsets", True),
    ("statefulsets", "statefulsets", True),
    ("cronjobs", "cronjobs", True),
    ("roles", "roles", True),
    ("rolebindings", "rolebindings", True),
    ("clusterroles", "clusterroles", False),
    ("clusterrolebindings", "clusterrolebindings", False),
]
LOG_ISSUES = {
    "Container keeps restarting",
    "Container has restarted repeatedly",
    "Container was terminated for using too much memory",
}
MAX_LOG_PODS = 8


def _images(rs):
    containers = ((rs.get("spec") or {}).get("template") or {}).get("spec", {}).get("containers") or []
    return sorted({c.get("image", "?") for c in containers})


def correlate_changes(findings, data):
    rs_info, by_dep = {}, {}
    for rs in data.get("replicasets", {}).get("items", []):
        meta = rs.get("metadata", {})
        ns, name = meta.get("namespace", "default"), meta.get("name", "")
        owner = next((o.get("name") for o in meta.get("ownerReferences") or [] if o.get("kind") == "Deployment"), None)
        try:
            rev = int((meta.get("annotations") or {}).get("deployment.kubernetes.io/revision", "0"))
        except ValueError:
            rev = 0
        info = {"name": name, "dep": owner, "rev": rev, "created": _parse_ts(meta.get("creationTimestamp")), "images": _images(rs)}
        rs_info[(ns, name)] = info
        if owner:
            by_dep.setdefault((ns, owner), []).append(info)
    for infos in by_dep.values():
        infos.sort(key=lambda i: i["rev"], reverse=True)
    pod_rs = {}
    for pod in data.get("pods", {}).get("items", []):
        meta = pod.get("metadata", {})
        owner = next((o.get("name") for o in meta.get("ownerReferences") or [] if o.get("kind") == "ReplicaSet"), None)
        if owner:
            pod_rs[(meta.get("namespace", "default"), meta.get("name"))] = owner
    now = datetime.now(timezone.utc)
    for item in findings:
        info = None
        if item["resource"].startswith("Pod/"):
            rs = pod_rs.get((item["namespace"], item["resource"][4:]))
            info = rs_info.get((item["namespace"], rs)) if rs else None
        elif item["resource"].startswith("Deployment/"):
            lst = by_dep.get((item["namespace"], item["resource"][11:]))
            info = lst[0] if lst else None
        if not info or not info["dep"] or not info["created"]:
            continue
        lines = [f"Deployment {info['dep']} revision {info['rev']} rolled out {_ago(info['created'])} (image: {', '.join(info['images']) or 'unknown'})"]
        prev = next((x for x in by_dep.get((item["namespace"], info["dep"]), []) if x["rev"] < info["rev"]), None)
        if prev and prev["images"] != info["images"]:
            lines.append(f"Image changed from {', '.join(prev['images'])} (revision {prev['rev']}, {_ago(prev['created'])})")
        elif prev:
            lines.append(f"Previous revision {prev['rev']} used the same image; the change is in the pod spec or configuration")
        item["changes"] = lines
        if (now - info["created"]).total_seconds() < 6 * 3600:
            item["recent_change"] = True


def _fetch_pod_logs(kubeconfig, context, namespace, pod, container, tail=25):
    base = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context, "logs", pod, "-n", namespace, "--tail", str(tail)]
    if container:
        base += ["-c", container]
    for extra, label in ((["--previous"], "previous container"), ([], "current container")):
        try:
            out = run_command(base + extra, timeout=20).strip()
        except RuntimeError:
            continue
        if out:
            return f"[{label}, last {tail} lines, secrets masked]\n" + mask_secrets(out)[-2500:]
    return ""


def attach_logs(kubeconfig, context, findings, report):
    targets = {}
    for item in findings:
        if item["resource"].startswith("Pod/"):
            targets.setdefault((item["namespace"], item["resource"][4:], item.get("container")), []).append(item)
    keys = list(targets)[:MAX_LOG_PODS]
    if not keys:
        return
    report(0.9, f"Collecting recent logs from {len(keys)} pod(s)...")
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(_fetch_pod_logs, kubeconfig, context, *key): key for key in keys}
        for future in as_completed(futures):
            try:
                text = future.result()
            except Exception:
                text = ""
            if not text:
                text = ("[no logs available: the pod's containers have not started (typical for Pending pods; "
                        "see the evidence above and the describe command below), logs may have rotated, "
                        "or RBAC may deny pods/log]")
            for item in targets[futures[future]]:
                item["logs"] = text
    for key in list(targets)[MAX_LOG_PODS:]:
        for item in targets[key]:
            item["logs"] = f"[log collection limited to {MAX_LOG_PODS} pods per scan; run the kubectl logs command below]"


def scan_cluster(kubeconfig, context, namespace, max_events, progress=None, with_logs=True, posture=False):
    def report(fraction, text):
        if progress:
            progress(fraction, text)

    findings, counts, warnings = [], {}, []
    scope = ["-n", namespace] if namespace else ["-A"]
    resources = [
        ("pods", ["get", "pods", *scope, "-o", "json"]),
        ("events", ["get", "events", *scope, "-o", "json"]),
        ("nodes", ["get", "nodes", "-o", "json"]),
        ("PVCs", ["get", "pvc", *scope, "-o", "json"]),
    ]
    hidden = set()
    for key, res, shown in OPTIONAL_RESOURCES:
        resources.append((key, ["get", res, *scope, "-o", "json"]))
        if not shown:
            hidden.add(key)
    if posture:
        for key, res, namespaced in POSTURE_RESOURCES:
            resources.append((key, ["get", res, *(scope if namespaced else []), "-o", "json"]))
            hidden.add(key)

    data, skipped, finished = {}, [], 0
    report(0.05, f"Fetching {len(resources)} resource types from {context}...")
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(run_kubectl, kubeconfig, context, cmd): key for key, cmd in resources}
        for future in as_completed(futures):
            key = futures[future]
            try:
                data[key] = future.result()
                if key not in hidden:
                    counts[key] = len(data[key].get("items", []))
            except RuntimeError as exc:
                low = str(exc).lower()
                if key == "nodes" and ("forbidden" in low or "cannot list" in low):
                    data[key] = {"items": []}
                    counts[key] = "skipped (no permission)"
                    warnings.append("Node checks were skipped because this identity cannot list nodes.")
                elif key not in REQUIRED_RESOURCES:
                    data[key] = {"items": []}
                    skipped.append(key)
                else:
                    raise
            finished += 1
            report(0.05 + 0.6 * finished / len(resources), f"Fetched {key} ({finished}/{len(resources)})")
    if skipped:
        warnings.append("Some optional checks were skipped (no access or unsupported): " + ", ".join(sorted(skipped)) + ".")

    report(0.7, "Correlating events and changes...")
    pod_data, event_data = data["pods"], data["events"]
    event_messages = {}
    for event in event_data.get("items", []):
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

    for pod in pod_data.get("items", []):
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

    report(0.8, "Analyzing...")
    analyze_pods(data["pods"], findings, context, namespace)
    analyze_events(data["events"], findings, context, namespace, max_events)
    analyze_nodes(data["nodes"], findings, context)
    analyze_pvcs(data["PVCs"], findings, context, namespace)
    analyze_deployments(data["deployments"], findings, context)
    analyze_services(data["services"], data["endpoints"], findings, context)
    analyze_ingresses(data["ingresses"], data["services"], findings, context)
    analyze_hpas(data["HPAs"], findings, context)
    analyze_jobs(data["jobs"], findings, context)
    analyze_pdbs(data["PDBs"], findings, context)
    correlate_changes(findings, data)
    if posture:
        kt_posture.analyze_posture(data["pods"], findings, context, namespace,
                                   replicasets=data.get("replicasets"))
        kt_deprecations.analyze(data, findings, context)
    if with_logs:
        attach_logs(kubeconfig, context, findings, report)
    report(1.0, "Scan complete")
    return findings, counts, warnings


def scan_fleet(pairs, max_events, progress=None, max_workers=3, posture=False):
    results, done = {}, 0

    def one(index, pair):
        kubeconfig, context = pair
        summary = {"context": context, "file": kubeconfig.name}
        try:
            found, counts, warns = scan_cluster(kubeconfig, context, None, max_events, posture=posture)
            summary.update({"result": "OK", "counts": counts, "warnings": warns})
        except RuntimeError as exc:
            found = []
            summary.update({"result": "ERROR", "error": str(exc), "counts": {}, "warnings": []})
        return index, summary, found

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(one, i, pair) for i, pair in enumerate(pairs)]
        for future in as_completed(futures):
            index, summary, found = future.result()
            results[index] = (summary, found)
            done += 1
            if progress:
                progress(done / len(pairs), f"Scanned {summary['context']} ({done} of {len(pairs)})")
    findings, summaries = [], []
    for index in sorted(results):
        summaries.append(results[index][0])
        findings.extend(results[index][1])
    return findings, summaries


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
            ]
            if item.get("changes"):
                lines.append("- **Recent changes:**")
                lines += [f"  - {change}" for change in item["changes"]]
            lines += [f"- **Suggested next step:** {item['action']}", ""]
            if item.get("logs"):
                lines += ["```text", item["logs"], "```", ""]
    lines += [
        "## Limitations", "",
        "- Context names may not uniquely identify physical clusters.",
        "- Contexts are scanned independently; unreachable or unauthorized contexts are reported as errors.",
        "- The scanner only samples recent pod logs (a few pods per scan); it does not read metrics, cloud-provider APIs, or network packet flows.",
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
    if getattr(args, "kubectl_timeout", None):
        os.environ["KUBETRIAGE_KUBECTL_TIMEOUT"] = str(args.kubectl_timeout)
    if getattr(args, "list_snoozes", False) or getattr(args, "unsnooze", None) or getattr(args, "snooze", None):
        return _cli_snooze(args)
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
    if not args.watch:
        return _cli_cycle(args, selected, config_dir)
    code = 1
    print(f"Watching every {args.watch}s. Press Ctrl+C to stop.", file=sys.stderr)
    try:
        while True:
            code = _cli_cycle(args, selected, config_dir)
            time.sleep(max(5, args.watch))
    except KeyboardInterrupt:
        return code


def _cli_cycle(args, selected, config_dir):
    findings, summaries = [], []
    for kubeconfig, context in selected:
        summary = {"context": context, "file": kubeconfig.name}
        try:
            found, counts, scan_warnings = scan_cluster(kubeconfig, context, args.namespace, args.max_events,
                                                        posture=getattr(args, "posture", False))
            findings.extend(found)
            summary.update({"result": "OK", "counts": counts, "warnings": scan_warnings})
            print(f"[{context}] scanned: {counts}")
            for warn in scan_warnings:
                print(f"[{context}] WARNING: {warn}", file=sys.stderr)
        except RuntimeError as exc:
            summary.update({"result": "ERROR", "error": str(exc)})
            print(f"[{context}] ERROR: {exc}", file=sys.stderr)
        summaries.append(summary)
    rules, rule_warns = kt_insights.load_rules(args.rules)
    for warn in rule_warns:
        print(f"WARNING: {warn}", file=sys.stderr)
    findings, ignored = kt_insights.enrich(findings, rules)
    if ignored:
        print(f"{ignored} finding(s) hidden by custom rules")
    diff = None
    tracked = False
    if not args.no_history:
        ok_contexts = [s["context"] for s in summaries if s.get("result") == "OK"]
        if len(ok_contexts) < len(summaries):
            print("WARNING: some clusters failed to scan; history and diff cover only the successful ones",
                  file=sys.stderr)
        if ok_contexts:
            try:
                scope = kt_store.scope_key([c for _, c in selected], args.namespace)
                diff = kt_store.track(findings, scope, args.history_db,
                                      clusters=ok_contexts if len(ok_contexts) < len(summaries) else None)
                tracked = True
            except Exception as exc:  # noqa: BLE001 - history must never break a scan
                print(f"WARNING: scan history unavailable: {type(exc).__name__}: {exc}", file=sys.stderr)
    if args.no_history:
        kt_store.annotate(findings)
    else:
        findings, snoozed = kt_store.partition(findings, args.history_db)
        if snoozed:
            print(f"{len(snoozed)} snoozed finding(s) hidden (see --list-snoozes)")
            diff = kt_store.filter_diff(diff, snoozed)
    if tracked:
        print(kt_store.diff_line(diff))
    incidents = kt_insights.group_incidents(findings)
    report = make_report(findings, summaries, config_dir, args.namespace)
    if incidents:
        report += "\n## Probable shared-cause incidents (heuristic)\n" + "".join(
            f"- [{i['severity']}] {i['issue']} - {i['count']} resources, {i['cause']} ({i['cluster']})\n" for i in incidents)
    if args.report:
        report_path = Path(args.report).expanduser()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report, encoding="utf-8")
        print(f"Report saved to {report_path.resolve()}")
    elif not args.watch:
        print(report)
    _cli_export(args, findings, summaries, selected)
    _cli_alert(args, findings, selected, diff)
    if not any(item.get("result") == "OK" for item in summaries):
        return 1
    fail_on = getattr(args, "fail_on", None)
    if fail_on:
        if any(item.get("result") != "OK" for item in summaries):
            print("Gate failed: at least one cluster could not be scanned, so it cannot be verified.", file=sys.stderr)
            return 1
        hits = kt_notify.alert_items(findings, fail_on)
        if hits:
            print(f"Gate failed: {len(hits)} finding(s) at {fail_on} or above.", file=sys.stderr)
            return 3
    return 0


def _cli_export(args, findings, summaries, selected):
    scope = ", ".join(c for _, c in selected)
    jobs = ((getattr(args, "metrics_file", None), lambda: kt_export.prometheus_metrics(findings, summaries), "Metrics"),
            (getattr(args, "json_out", None),
             lambda: kt_export.dumps(kt_export.findings_payload(findings, summaries, scope)), "JSON findings"),
            (getattr(args, "sarif_out", None), lambda: kt_export.dumps(kt_export.sarif(findings)), "SARIF"))
    for target, build, label in jobs:
        if not target:
            continue
        try:
            print(f"{label} written to {kt_export.write_atomic(target, build())}")
        except OSError as exc:
            print(f"WARNING: could not write {label.lower()} to {target}: {exc}", file=sys.stderr)


def _cli_snooze(args):
    path = args.history_db
    try:
        if args.unsnooze:
            ok = kt_store.unsnooze(args.unsnooze, path)
            print("Unsnoozed." if ok else "No such snooze.")
            return 0 if ok else 1
        if args.snooze:
            until = kt_store.snooze(args.snooze, args.snooze_hours, args.snooze_reason or "", "", path)
            print(f"Snoozed {args.snooze} until {kt_store.format_ts(until)}")
            return 0
        rows = kt_store.list_snoozes(path)
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: snooze store unavailable: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print("No active snoozes.")
    for row in rows:
        extra = f" - {row['reason']}" if row["reason"] else ""
        print(f"{row['fp']}\tuntil {kt_store.format_ts(row['until'])}\t{row['label']}{extra}")
    return 0


def _cli_alert(args, findings, selected, diff):
    slack = args.notify_slack or os.environ.get("KUBETRIAGE_SLACK_WEBHOOK")
    teams = args.notify_teams or os.environ.get("KUBETRIAGE_TEAMS_WEBHOOK")
    pagerduty = getattr(args, "notify_pagerduty", None) or os.environ.get("KUBETRIAGE_PAGERDUTY_KEY")
    webhook = getattr(args, "notify_webhook", None) or os.environ.get("KUBETRIAGE_WEBHOOK")
    if not args.alert_on or not (slack or teams or args.notify_email or pagerduty or webhook):
        return
    only_new = diff is not None and not args.alert_repeat
    if not kt_notify.alert_items(findings, args.alert_on, only_new):
        print(f"No {'new ' if only_new else ''}findings at {args.alert_on} or above - no alert sent.")
        return
    scope = ", ".join(c for _, c in selected)
    text = kt_notify.build_summary(findings, scope, args.alert_on, diff, only_new)
    http_ok = os.environ.get("KUBETRIAGE_ALLOW_HTTP_WEBHOOK") == "1"  # testing against a local mock only
    results = kt_notify.notify(
        text, slack, teams, args.notify_email, pagerduty=pagerduty, webhook=webhook,
        dedup_key="kubetriage-" + hashlib.sha256(f"{scope}|{args.alert_on}".encode()).hexdigest()[:20],
        severity=kt_notify.top_severity(findings, args.alert_on, only_new),
        payload=kt_notify.build_payload(findings, scope, args.alert_on, diff, only_new), allow_http=http_ok)
    for channel, outcome in results.items():
        print(f"Alert via {channel}: {outcome}")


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
        for field in ("server", "proxy-url"):
            if cluster.get(field):
                try:
                    kt_netguard.check_url(cluster[field], ("https",) if field == "server" else ("http", "https", "socks5"))
                except ValueError as exc:
                    errors.append(f"cluster {cluster_name!r} {field} rejected: {exc}")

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


_UPLOAD_DIRS = []


def _cleanup_upload_dirs():
    for path in _UPLOAD_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup_upload_dirs)


def _upload_dir(st, uploads, source_id: str) -> Path:
    """Validate and write uploads once; reuse the same private dir on every rerun.

    A stable path keeps the context/namespace caches valid, so widget
    interactions no longer re-run kubectl.
    """
    store = st.session_state.setdefault("_upload_dirs", {})
    existing = store.get(source_id)
    if existing and Path(existing).is_dir():
        return Path(existing)
    for old in list(store.values()):
        shutil.rmtree(old, ignore_errors=True)
    store.clear()
    temp_dir = tempfile.mkdtemp(prefix="kubetriage-upload-")
    try:
        _write_uploaded_kubeconfigs(uploads, Path(temp_dir))
    except RuntimeError:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    _UPLOAD_DIRS.append(temp_dir)
    store[source_id] = temp_dir
    return Path(temp_dir)


def _cached_contexts(st, config_dir_str: str):
    @st.cache_data(ttl=300, show_spinner="Discovering clusters in your kubeconfig…")
    def _load(path_str: str):
        return [(str(p), c) for p, c in get_contexts(Path(path_str))]
    return [(Path(p), c) for p, c in _load(config_dir_str)]


def _cached_namespaces(st, kubeconfig_str: str, context: str):
    @st.cache_data(ttl=300, show_spinner="Loading namespaces from the cluster…")
    def _load(kc_str: str, ctx: str):
        return get_namespaces(Path(kc_str), ctx)
    return _load(kubeconfig_str, context)


FLEET_KEY = "__fleet__"


def _aggregate_summaries(summaries):
    """Combine per-cluster summaries into one summary for the shared KPI tiles."""
    counts, warnings = {}, []
    for s in summaries:
        if s.get("result") != "OK":
            continue
        for k, v in (s.get("counts") or {}).items():
            if isinstance(v, int):
                counts[k] = counts.get(k, 0) + v
        warnings += [f"[{s.get('context')}] {w}" for w in s.get("warnings", [])]
    return {"context": "All clusters", "file": "-", "result": "OK", "counts": counts, "warnings": warnings}


def _select_single(st, contexts, source_id):
    """Cluster + namespace selectors. Returns (kubeconfig, context, namespaces, namespace) or None."""
    context_map = {f"{context}  ·  {path.name}": (path, context) for path, context in contexts}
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
        return None
    if not namespaces:
        st.warning(f"The API returned no namespaces for context `{context}`.")
        return None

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
            st.toast(f"Refreshed: {len(namespaces)} namespace(s) found.", icon="✅")
        except RuntimeError as exc:
            st.error(f"Namespace refresh failed: {exc}")
            return None
    return kubeconfig, context, namespaces, namespace


def _render_dashboard(st, config_dir: Path, source_id: str, source_label: str, max_events: int):
    """Render cluster selection and scan results below the single app header."""

    if shutil.which("kubectl"):
        kubectl_ok = True
    else:
        with st.spinner("Preparing kubectl (one-time download)…"):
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

    fleet = False
    if len(contexts) > 1:
        mode = st.radio("Scan scope", ["Single cluster", f"All clusters ({len(contexts)})"],
                        horizontal=True, key=f"scope_mode::{source_id}")
        fleet = mode != "Single cluster"

    kubeconfig = context = None
    namespaces, namespace, namespace_filter = [], "All namespaces", None
    if fleet:
        context = FLEET_KEY
        st.caption(f"**Scope:** all {len(contexts)} contexts · all namespaces · scanned {3} at a time, read-only")
        run_scan = st.button("▶ Run fleet scan", type="primary", use_container_width=True, key=f"run_fleet::{source_id}")
    else:
        picked = _select_single(st, contexts, source_id)
        if picked is None:
            return
        kubeconfig, context, namespaces, namespace = picked
        namespace_filter = None if namespace == "All namespaces" else namespace
        st.caption(f"**Scope:** `{context}` · `{kubeconfig.name}` · `{namespace}` · {len(namespaces)} namespaces discovered")
        run_scan = st.button("▶ Run incident scan", type="primary", use_container_width=True, key=f"run_single::{source_id}")

    kc_name = f"{len(contexts)} contexts" if fleet else kubeconfig.name
    if run_scan:
        slot = st.empty()
        bar = slot.progress(0, text="Starting read-only scan…")

        def on_progress(fraction, text):
            bar.progress(min(max(fraction, 0.0), 1.0), text=text)

        posture = bool(st.session_state.get("kt_posture", False))
        if fleet:
            findings, summaries = scan_fleet(contexts, max(1, int(max_events)), progress=on_progress, posture=posture)
        else:
            summary = {"context": context, "file": kubeconfig.name}
            try:
                findings, counts, scan_warnings = scan_cluster(
                    kubeconfig, context, namespace_filter, max(1, int(max_events)), progress=on_progress,
                    posture=posture)
                summary.update({"result": "OK", "counts": counts, "warnings": scan_warnings})
            except RuntimeError as exc:
                summary.update({"result": "ERROR", "error": str(exc)})
                findings = []
            summaries = [summary]
        slot.empty()
        post_warnings, diff, trend = [], None, []
        rules, rule_warns = kt_insights.load_rules()
        post_warnings += rule_warns
        findings, ignored = kt_insights.enrich(findings, rules)
        if ignored:
            post_warnings.append(f"{ignored} finding(s) hidden by your custom rules.")
        scope_key = kt_store.scope_key([c for _, c in contexts] if fleet else [context],
                                       None if fleet else namespace_filter)
        if st.session_state.get("kt_history", True):
            ok_contexts = [s["context"] for s in summaries if s.get("result") == "OK"]
            if len(ok_contexts) < len(summaries):
                post_warnings.append("Some clusters failed to scan: history and the diff cover only the successful ones, so the failed clusters' findings are not reported as resolved.")
            if ok_contexts:
                try:
                    diff = kt_store.track(findings, scope_key,
                                          clusters=ok_contexts if len(ok_contexts) < len(summaries) else None)
                    trend = kt_store.trend(scope_key)
                except Exception as exc:  # noqa: BLE001 - history must never break a scan
                    post_warnings.append(f"Scan history unavailable: {type(exc).__name__}: {exc}")
        st.session_state["last_scan"] = {
            "diff": diff, "trend": trend, "post_warnings": post_warnings,
            "source_id": source_id, "source_label": source_label, "fleet": fleet,
            "context": context, "kubeconfig_name": kc_name,
            "namespace": namespace_filter, "findings": findings, "summaries": summaries,
            "config_dir": source_label,
        }

    result = st.session_state.get("last_scan")
    if not result:
        st.markdown("### Ready to scan")
        st.caption("Choose a cluster and namespace (or scan all clusters), then run the scan.")
        return
    if (result.get("source_id") != source_id or result["context"] != context
            or result.get("kubeconfig_name") != kc_name or result["namespace"] != namespace_filter):
        st.warning("Your selection or kubeconfig source has changed. Run a new scan to display results for the current scope.")
        return
    summaries = result["summaries"]
    errors = [item for item in summaries if item.get("result") == "ERROR"]
    for item in errors:
        st.error(f"Scan failed for `{item['context']}`: {item.get('error', 'Unknown error')}")
    if errors and (not fleet or len(errors) == len(summaries)):
        return

    findings = result["findings"]
    findings, snoozed = kt_store.partition(findings)
    result = {**result, "diff": kt_store.filter_diff(result.get("diff"), snoozed)}
    summary = _aggregate_summaries(summaries) if fleet else summaries[0]
    now = datetime.now(timezone.utc)
    report = make_report(findings, summaries, result["config_dir"], result["namespace"])
    payload = {"generated_at": now.isoformat(), "context": "all" if fleet else context,
               "namespace": namespace_filter or "all", "summary": summary, "findings": findings}
    if fleet:
        payload.update({"scope": "fleet", "summaries": summaries})
    scope_text = (f"{len(summaries)} clusters" if fleet else f"{context} / {namespace}")
    for warn in result.get("post_warnings", []):
        st.warning(warn, icon="⚠️")
    incidents = kt_insights.group_incidents(findings)
    render_data = {
        "diff": result.get("diff"), "trend": result.get("trend"), "incidents": incidents,
        "findings": findings, "summary": summary,
        "context": "All clusters" if fleet else context,
        "namespace_label": namespace, "kubeconfig_name": kc_name,
        "namespaces_count": len(namespaces), "report_md": report,
        "report_json": json.dumps(payload, indent=2),
        "report_html": kt_ui.build_html_report(findings, summaries, scope_text, now.strftime("%Y-%m-%d %H:%M UTC")),
        "fleet": summaries if fleet else None,
        "snoozed_count": len(snoozed),
        "report_sarif": kt_export.dumps(kt_export.sarif(findings)),
        "base_name": "kubetriage-fleet" if fleet else f"kubetriage-{context}-{namespace_filter or 'all-namespaces'}",
    }
    kt_ui.render_results(st, render_data)
    kt_ui.render_snooze_panel(st, findings, snoozed)
    kt_actions.render_actions(st, {"findings": findings, "scope_text": scope_text, "diff": result.get("diff")})


def main():
    import streamlit as st

    st.set_page_config(page_title="KubeTriage · Kubernetes Incident Triage", page_icon="🩺",
                       layout="wide", initial_sidebar_state="expanded")
    kt_ui.inject_css(st)

    with st.sidebar:
        kt_ui.sidebar_brand(st)
        kt_ui.sidebar_heading(st, "Connection")
        source_mode = st.radio("Kubeconfig source", ["Upload kubeconfig", "Use local directory"], index=0,
                               help="Upload self-contained kubeconfig YAML files, or use a local directory when running KubeTriage on your own machine.")
        uploads = []
        config_dir_text = ""
        if source_mode == "Upload kubeconfig":
            uploads = st.file_uploader("Kubeconfig YAML file(s)", type=["yaml", "yml"], accept_multiple_files=True,
                                       help="Files are used temporarily for this session. Upload only kubeconfigs you are authorized to use.") or []
            st.warning("Uploaded kubeconfigs contain credentials and are sent to the server running this app. Use only over HTTPS on a trusted deployment. Exec plugins and external credential files are rejected.", icon="🔐")
        else:
            config_dir_text = st.text_input("Kubeconfig directory", value=os.environ.get("KUBETRIAGE_CONFIG_DIR", str(DEFAULT_CONFIG_DIR)),
                                            help="Directory containing YAML kubeconfig files on the machine running KubeTriage.")
        kt_ui.sidebar_heading(st, "Scan settings")
        max_events = st.number_input("Maximum event findings", min_value=1, max_value=200, value=30, step=1,
                                     help="Caps distinct event-based findings per scan; pod, node, and PVC checks remain independent.")
        st.checkbox("Save scan history (local SQLite)", value=True, key="kt_history",
                    help=f"Stores findings (with evidence and masked logs) in {kt_store.db_path()} to show new/resolved/persisting changes.")
        st.checkbox("Include best-practice & security posture checks", value=False, key="kt_posture",
                    help="Adds findings for privileged/root containers, host access, :latest images, missing "
                         "resource limits and probes. Skips kube-system. Takes effect on the next scan.")
        kt_ui.sidebar_safeguards(st)

    uploaded = source_mode == "Upload kubeconfig"
    connected = bool(uploads) if uploaded else Path(config_dir_text).expanduser().is_dir()
    kt_ui.render_topbar(st, connected, "last_scan" in st.session_state)

    if uploaded:
        if not uploads:
            kt_ui.render_landing(st)
            return
        # Fingerprint content for stable session-state identity; never use user filenames as paths.
        digest = hashlib.sha256()
        for upload in uploads:
            digest.update(upload.name.encode("utf-8", errors="replace"))
            digest.update(upload.getvalue())
        source_id = "upload-" + digest.hexdigest()[:16]
        source_label = "uploaded kubeconfigs (temporary files; not intentionally persisted)"
        try:
            config_dir = _upload_dir(st, uploads, source_id)
        except RuntimeError as exc:
            st.error(f"Could not use uploaded kubeconfig: {exc}")
            kt_ui.render_footer(st)
            return
        _render_dashboard(st, config_dir, source_id, source_label, int(max_events))
        kt_ui.render_footer(st)
        return

    config_dir = Path(config_dir_text).expanduser().resolve()
    if not config_dir.is_dir():
        st.error(f"Kubeconfig directory does not exist: `{config_dir}`")
        return
    source_id = "local-" + hashlib.sha256(str(config_dir).encode()).hexdigest()[:16]
    _render_dashboard(st, config_dir, source_id, str(config_dir), int(max_events))
    kt_ui.render_footer(st)


def build_cli_parser():
    parser = argparse.ArgumentParser(description="KubeTriage read-only Kubernetes incident triage")
    parser.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR), help="Directory containing YAML kubeconfig files")
    parser.add_argument("--list-contexts", action="store_true", help="List discovered contexts")
    parser.add_argument("--scan", help="Context name to scan, or 'all' to scan all discovered contexts")
    parser.add_argument("--namespace", help="Limit findings to one namespace; omit to scan all namespaces")
    parser.add_argument("--report", help="Write Markdown report to this path")
    parser.add_argument("--max-events", type=int, default=30, help="Maximum distinct event findings per cluster")
    parser.add_argument("--history-db", help="SQLite history path (default ~/.kubetriage/history.db or $KUBETRIAGE_DB)")
    parser.add_argument("--no-history", action="store_true", help="Do not read or write scan history")
    parser.add_argument("--rules", help="Custom rules YAML (default ~/.kubetriage/rules.yaml or $KUBETRIAGE_RULES)")
    parser.add_argument("--alert-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        help="Send notifications when findings at/above this severity appear")
    parser.add_argument("--alert-repeat", action="store_true", help="Alert on persisting findings too, not only new ones")
    parser.add_argument("--notify-slack", help="Slack webhook URL (or $KUBETRIAGE_SLACK_WEBHOOK)")
    parser.add_argument("--notify-teams", help="Teams webhook URL (or $KUBETRIAGE_TEAMS_WEBHOOK)")
    parser.add_argument("--notify-email", help="Email recipient (SMTP via $KUBETRIAGE_SMTP_HOST/PORT/USER/PASSWORD/FROM)")
    parser.add_argument("--watch", type=int, metavar="SECONDS", help="Repeat the scan every SECONDS (scheduled scans)")
    parser.add_argument("--posture", action="store_true", help="Include best-practice & security posture checks")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        help="CI gate: exit 3 if any finding is at/above this severity (exit 1 if a cluster could not be scanned)")
    parser.add_argument("--metrics-file", help="Write Prometheus textfile-collector metrics to this path (atomic)")
    parser.add_argument("--json-out", help="Write findings as JSON to this path (atomic; logs omitted)")
    parser.add_argument("--notify-pagerduty", help="PagerDuty Events v2 routing key (or $KUBETRIAGE_PAGERDUTY_KEY)")
    parser.add_argument("--notify-webhook", help="Generic JSON webhook URL (or $KUBETRIAGE_WEBHOOK)")
    parser.add_argument("--sarif-out", help="Write findings as SARIF 2.1.0 to this path (atomic)")
    parser.add_argument("--snooze", metavar="FP", help="Snooze a finding by its ID (shown in reports/UI)")
    parser.add_argument("--snooze-hours", type=float, default=24, help="Snooze duration in hours (default 24)")
    parser.add_argument("--snooze-reason", help="Reason recorded with --snooze")
    parser.add_argument("--unsnooze", metavar="FP", help="Remove a snooze by finding ID")
    parser.add_argument("--list-snoozes", action="store_true", help="List active snoozes")
    parser.add_argument("--kubectl-timeout", type=int, metavar="SECONDS",
                        help="Per-kubectl-call timeout (default 45, or $KUBETRIAGE_KUBECTL_TIMEOUT)")
    return parser


CLI_FLAGS = ("--scan", "--list-contexts", "--help", "-h", "--snooze", "--unsnooze", "--list-snoozes")


def is_cli_invocation(argv):
    """True if argv holds a CLI flag, including the `--flag=value` form."""
    return any(arg.split("=", 1)[0] in CLI_FLAGS for arg in argv)


if __name__ == "__main__":
    # Streamlit runs this file without CLI flags. Normal Python invocation keeps CLI mode.
    if is_cli_invocation(sys.argv[1:]):
        cli_args = build_cli_parser().parse_args()
        raise SystemExit(run_cli(cli_args))
    main()
