"""Opt-in best-practice and security posture checks.

Read-only: works on the pod list that the scan has already fetched, so it adds no
extra API calls. Findings are aggregated per workload (replicas of one Deployment
produce one finding per issue, not one per pod) and carry ``category: posture``.
"""
import re

SKIP_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL"}
_RS_HASH = re.compile(r"-[a-z0-9]{3,10}$")  # fallback: pod-template-hash suffix on ReplicaSet names

# issue -> (severity, remediation). Issue wording avoids runbook needles of other checks.
CHECKS = {
    "Container runs privileged": (
        "HIGH", "Remove `privileged: true` from the container securityContext unless it is truly required; "
                "grant only the specific capabilities needed."),
    "Container adds dangerous Linux capabilities": (
        "HIGH", "Drop the extra capabilities (`securityContext.capabilities.drop: [ALL]`) and add back only what is needed."),
    "Container runs as root": (
        "MEDIUM", "Set `runAsNonRoot: true` and a non-zero `runAsUser` in the pod or container securityContext."),
    "Pod shares host namespaces": (
        "MEDIUM", "Remove hostNetwork/hostPID/hostIPC unless the workload is a node-level agent that needs them."),
    "Pod mounts a host filesystem path": (
        "MEDIUM", "Replace hostPath volumes with PVCs, emptyDir or ConfigMaps/Secrets where possible."),
    "Image uses a mutable tag": (
        "LOW", "Pin images to an immutable version tag or digest (`image: repo/app@sha256:...`) so rollouts and rollbacks are reproducible."),
    "No resource requests or limits set": (
        "LOW", "Set CPU/memory requests and a memory limit so the scheduler can place pods and one pod cannot starve a node."),
    "No health probes configured": (
        "LOW", "Add readiness and liveness probes so traffic only reaches ready pods and hung containers are restarted."),
}


def _replicaset_owners(replicasets):
    """{(namespace, replicaset): (kind, name) of its controller, or None if standalone}."""
    out = {}
    for rs in (replicasets or {}).get("items", []):
        meta = rs.get("metadata") or {}
        owner = next(iter(meta.get("ownerReferences") or []), None)
        out[(meta.get("namespace", "default"), meta.get("name", ""))] = (
            (owner.get("kind", "Deployment"), owner.get("name", "")) if owner else None)
    return out


def _workload(meta, rs_owners=None):
    owner = next(iter(meta.get("ownerReferences") or []), None)
    if not owner:
        return "Pod", meta.get("name", "unknown")
    kind, name = owner.get("kind", "Pod"), owner.get("name", "unknown")
    if kind == "ReplicaSet":
        key = (meta.get("namespace", "default"), name)
        if rs_owners is not None and key in rs_owners:  # authoritative: the ReplicaSet's own owner
            return rs_owners[key] or ("ReplicaSet", name)
        base = _RS_HASH.sub("", name)  # ReplicaSet list unavailable: guess from the name
        return ("Deployment", base) if base != name else ("ReplicaSet", name)
    return kind, name


def _mutable_image(image):
    if not image or "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True  # untagged means :latest
    return last.rsplit(":", 1)[1].lower() in ("latest", "")


def analyze_posture(pods, findings, cluster, namespace_filter=None, replicasets=None):
    """Append posture findings to ``findings``; returns how many were added.

    ``replicasets`` (the scan's ReplicaSet list) lets pods be attributed to their real owner
    instead of guessing a Deployment from the ReplicaSet name.
    """
    agg = {}
    rs_owners = _replicaset_owners(replicasets) if replicasets is not None else None

    def hit(ns, kind, name, pod_name, issue, detail):
        row = agg.setdefault((ns, kind, name, issue), {"pods": set(), "details": []})
        row["pods"].add(pod_name)
        if detail not in row["details"]:
            row["details"].append(detail)

    for pod in (pods or {}).get("items", []):
        meta = pod.get("metadata") or {}
        ns = meta.get("namespace", "default")
        if ns in SKIP_NAMESPACES or (namespace_filter and ns != namespace_filter):
            continue
        if (pod.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        spec = pod.get("spec") or {}
        if not spec:
            continue
        kind, name = _workload(meta, rs_owners)
        pod_name = meta.get("name", "unknown")
        psc = spec.get("securityContext") or {}

        shared = [f for f in ("hostNetwork", "hostPID", "hostIPC") if spec.get(f)]
        if shared:
            hit(ns, kind, name, pod_name, "Pod shares host namespaces", ", ".join(shared) + " enabled")
        paths = [(v.get("hostPath") or {}).get("path", "?") for v in spec.get("volumes") or [] if v.get("hostPath")]
        if paths:
            hit(ns, kind, name, pod_name, "Pod mounts a host filesystem path", "hostPath: " + ", ".join(sorted(set(paths))))

        containers = [(c, True) for c in spec.get("initContainers") or []] + \
                     [(c, False) for c in spec.get("containers") or []]
        for c, is_init in containers:
            cname = ("init " if is_init else "") + c.get("name", "?")
            sc = c.get("securityContext") or {}
            if sc.get("privileged"):
                hit(ns, kind, name, pod_name, "Container runs privileged", f"container {cname}: privileged: true")
            caps = {str(x).upper() for x in ((sc.get("capabilities") or {}).get("add") or [])} & DANGEROUS_CAPS
            if caps:
                hit(ns, kind, name, pod_name, "Container adds dangerous Linux capabilities",
                    f"container {cname}: adds " + ", ".join(sorted(caps)))
            uid = sc["runAsUser"] if "runAsUser" in sc else psc.get("runAsUser")
            if uid == 0:
                hit(ns, kind, name, pod_name, "Container runs as root", f"container {cname}: runAsUser 0")
            image = c.get("image", "")
            if _mutable_image(image):
                hit(ns, kind, name, pod_name, "Image uses a mutable tag", f'container {cname}: image "{image}"')
            if is_init:
                continue  # init containers: no probes, and short-lived resource use
            res = c.get("resources") or {}
            req, lim = res.get("requests") or {}, res.get("limits") or {}
            missing = [label for label, ok in (("cpu request", "cpu" in req), ("memory request", "memory" in req),
                                               ("memory limit", "memory" in lim)) if not ok]
            if missing:
                hit(ns, kind, name, pod_name, "No resource requests or limits set",
                    f"container {cname}: missing " + ", ".join(missing))
            if kind not in ("Job", "CronJob"):
                no_probe = [label for label, key in (("readiness", "readinessProbe"), ("liveness", "livenessProbe"))
                            if not c.get(key)]
                if no_probe:
                    hit(ns, kind, name, pod_name, "No health probes configured",
                        f"container {cname}: no " + " or ".join(no_probe) + " probe")

    added = 0
    for (ns, kind, name, issue), row in sorted(agg.items()):
        severity, action = CHECKS[issue]
        shown = row["details"][:5]
        more = len(row["details"]) - len(shown)
        evidence = "; ".join(shown) + (f" (+{more} more)" if more > 0 else "")
        evidence += f" [{len(row['pods'])} pod(s)]"
        cmd = f"Inspect with `kubectl get {kind.lower()} {name} -n {ns} -o yaml`. "
        findings.append({
            "cluster": cluster, "severity": severity, "namespace": ns, "resource": f"{kind}/{name}",
            "issue": issue, "evidence": evidence, "action": cmd + action,
            "category": "posture", "pods_affected": len(row["pods"]),
        })
        added += 1
    return added
