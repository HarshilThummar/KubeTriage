"""Root-cause grouping, runbooks and user-defined rules for KubeTriage findings."""
import os
import re
from pathlib import Path

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

_IMAGE_RE = re.compile(r"""image\s*["']([^"'\s]+)["']""", re.I)
_HASH_SUFFIX = re.compile(r"(-[a-f0-9]{6,10})?-[a-z0-9]{5}$")


def _sev(item):
    return SEV_RANK.get(str(item.get("severity", "")).upper(), 0)


def _cause(item):
    """Best-effort shared-cause token: image ref > owning workload name > namespace."""
    match = _IMAGE_RE.search(item.get("evidence", "") or "")
    if match:
        return "image " + match.group(1)
    kind, _, name = str(item.get("resource", "")).partition("/")
    if kind == "Pod" and name:
        base = _HASH_SUFFIX.sub("", name)
        if base and base != name:
            return "workload " + base
    return "namespace " + str(item.get("namespace") or "-")


def group_incidents(findings):
    """Group symptoms sharing (cluster, issue, cause). Returns incidents with >= 2 members,
    highest severity first. Heuristic: members are *probably* one root cause, not proven."""
    groups = {}
    for item in findings:
        key = (item.get("cluster", ""), item.get("issue", ""), _cause(item))
        groups.setdefault(key, []).append(item)
    incidents = []
    for (cluster, issue, cause), members in groups.items():
        if len(members) < 2:
            continue
        top = max(members, key=_sev)
        incidents.append({
            "cluster": cluster, "issue": issue, "cause": cause, "count": len(members),
            "severity": top.get("severity", "INFO"), "members": members,
            "runbook": members[0].get("runbook"),
            "action": top.get("action", ""),
        })
    incidents.sort(key=lambda i: (-SEV_RANK.get(str(i["severity"]).upper(), 0), -i["count"]))
    return incidents


RUNBOOKS = [
    ("image pull", {
        "title": "Image pull failure",
        "steps": ["`kubectl describe pod <pod> -n <ns>` - read the exact pull error in Events.",
                  "Confirm the image and tag: `kubectl get <workload> -n <ns> -o jsonpath='{.spec.template.spec.containers[*].image}'`.",
                  "Check the tag exists in the registry and that imagePullSecrets / ServiceAccount grant access.",
                  "Check node egress/DNS to the registry if the error is a timeout."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>` to return to the last working image.",
                     "Or `kubectl set image deployment/<name> <container>=<known-good-image> -n <ns>`."]}),
    ("terminated for using too much memory", {
        "title": "OOMKilled container",
        "steps": ["`kubectl logs <pod> -n <ns> --previous` - look at what ran before the kill.",
                  "Compare `kubectl top pod <pod> -n <ns> --containers` with the memory limit.",
                  "Check for a recent memory-hungry release or a leak (rising usage until restart)."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>` if it began after a release.",
                     "Short-term: raise the memory limit; long-term: fix the leak or right-size requests."]}),
    ("restart", {
        "title": "Crash-looping / restarting container",
        "steps": ["`kubectl logs <pod> -n <ns> --previous` for the last crash output.",
                  "`kubectl describe pod <pod> -n <ns>` - check exit code, reason, probes, and events.",
                  "Verify config/secrets/env the container needs and the liveness probe thresholds."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>`.",
                     "Revert the most recent ConfigMap/Secret change if the restarts began right after it."]}),
    ("pod is pending", {
        "title": "Pod cannot be scheduled",
        "steps": ["`kubectl describe pod <pod> -n <ns>` - read the FailedScheduling message.",
                  "Check node capacity (`kubectl describe nodes | grep -A5 Allocated`), taints/tolerations, and affinity.",
                  "Check PVCs the pod mounts are Bound."],
        "rollback": ["Scale down competing workloads or add node capacity.",
                     "Revert recent resource request / affinity changes."]}),
    ("pod is not running", {
        "title": "Pod not running",
        "steps": ["`kubectl describe pod <pod> -n <ns>` and read Events and container states.",
                  "`kubectl logs <pod> -n <ns> --all-containers` if any container has started."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>` if tied to a recent rollout."]}),
    ("no ready endpoints", {
        "title": "Service has no ready endpoints",
        "steps": ["`kubectl get endpoints <svc> -n <ns>`.",
                  "`kubectl get pods -n <ns> --show-labels` and compare labels with the Service selector.",
                  "Check readiness probes - pods that are not Ready are excluded from endpoints."],
        "rollback": ["Restore the previous selector/labels from version control.",
                     "`kubectl rollout undo deployment/<backing-deployment> -n <ns>` if pods broke after a release."]}),
    ("rollout is stuck", {
        "title": "Stuck Deployment rollout",
        "steps": ["`kubectl rollout status deployment/<name> -n <ns>`.",
                  "`kubectl describe deployment <name> -n <ns>` and inspect the new ReplicaSet's pods."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>`."]}),
    ("progressdeadlineexceeded", {
        "title": "Rollout exceeded its progress deadline",
        "steps": ["`kubectl rollout status deployment/<name> -n <ns>`.",
                  "Inspect new pods for pull, crash, readiness or quota errors."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>`."]}),
    ("deployment", {
        "title": "Deployment unavailable / below desired replicas",
        "steps": ["`kubectl describe deployment <name> -n <ns>`.",
                  "`kubectl get pods -n <ns>` and diagnose the failing pods (they carry their own findings)."],
        "rollback": ["`kubectl rollout undo deployment/<name> -n <ns>`."]}),
    ("hpa", {
        "title": "HorizontalPodAutoscaler problem",
        "steps": ["`kubectl describe hpa <name> -n <ns>`.",
                  "Verify metrics-server (`kubectl top pods -n <ns>`) and that target pods set resource requests."],
        "rollback": ["Restore the previous HPA min/max from version control.",
                     "If pinned at max, raise maxReplicas deliberately after checking load."]}),
    ("missing service", {
        "title": "Ingress points at a missing Service",
        "steps": ["`kubectl describe ingress <name> -n <ns>`.", "`kubectl get svc -n <ns>` - confirm the backend name and port."],
        "rollback": ["Revert the Ingress to its previous manifest or recreate the Service."]}),
    ("job failed", {
        "title": "Job failed",
        "steps": ["`kubectl describe job <name> -n <ns>`.", "`kubectl logs job/<name> -n <ns>`."],
        "rollback": ["Fix the cause, then delete and re-create the Job (`kubectl delete job <name> -n <ns>`)."]}),
    ("poddisruptionbudget", {
        "title": "PodDisruptionBudget blocks disruptions",
        "steps": ["`kubectl describe pdb <name> -n <ns>`.", "Make the selected pods healthy; drains stay blocked until they are."],
        "rollback": ["Temporarily relax minAvailable/maxUnavailable if a drain is urgent."]}),
    ("node is not ready", {
        "title": "Node NotReady",
        "steps": ["`kubectl describe node <node>` - conditions and events.",
                  "Check kubelet, container runtime, disk/memory pressure and network on the node."],
        "rollback": ["`kubectl cordon <node>` then `kubectl drain <node> --ignore-daemonsets` to move workloads."]}),
    ("runs privileged", {
        "title": "Privileged container",
        "steps": ["`kubectl get <workload> -n <ns> -o yaml` and find `privileged: true`.",
                  "Confirm whether the workload really needs host-level access; if not, remove it and add only specific capabilities."],
        "rollback": ["Re-deploy from the manifest in version control with the securityContext tightened."]}),
    ("dangerous linux capabilities", {
        "title": "Dangerous Linux capabilities",
        "steps": ["Review `securityContext.capabilities.add` in the workload spec.",
                  "Use `drop: [ALL]` and add back only the minimum required."],
        "rollback": ["Re-deploy from version control with the capability list reduced."]}),
    ("runs as root", {
        "title": "Container runs as root",
        "steps": ["Set `runAsNonRoot: true` and `runAsUser` to a non-zero UID; fix file permissions in the image if it breaks."],
        "rollback": ["Revert the securityContext change if the application cannot start as non-root."]}),
    ("host namespaces", {
        "title": "Host namespace sharing",
        "steps": ["Remove hostNetwork/hostPID/hostIPC unless this is a node agent (CNI, log shipper, monitoring)."],
        "rollback": ["Restore the previous pod spec if the workload depends on host networking."]}),
    ("removed kubernetes api", {
        "title": "Removed Kubernetes API version",
        "steps": ["Find every manifest using the old apiVersion (`grep -rn 'apiVersion: <old>' .`) and upgrade it to the replacement version.",
                  "Check Helm charts and operators that render these objects, and update them as well.",
                  "Run `kubectl convert` or your CI manifest linter on the result before applying."],
        "rollback": ["Not required; the live object is already served at the new version. Only the stored manifest needs updating."]}),
    ("host filesystem path", {
        "title": "hostPath volume",
        "steps": ["Replace hostPath with a PVC, emptyDir, ConfigMap or Secret; if unavoidable, mount read-only and narrow the path."],
        "rollback": ["Restore the previous volume definition if data lives on the node."]}),
    ("mutable tag", {
        "title": "Mutable image tag",
        "steps": ["Pin the image to a version tag or digest so every pod runs identical code and rollbacks are exact."],
        "rollback": ["Not required; this is a hygiene improvement."]}),
    ("requests or limits", {
        "title": "Missing resource requests/limits",
        "steps": ["Measure real usage with `kubectl top pod -n <ns> --containers` and set requests near typical usage and a memory limit above peak."],
        "rollback": ["Raise the limit if pods start getting OOMKilled after the change."]}),
    ("health probes", {
        "title": "Missing readiness/liveness probes",
        "steps": ["Add a readinessProbe (gates traffic) and a livenessProbe (restarts hung containers) with sensible thresholds."],
        "rollback": ["Loosen probe thresholds if healthy pods are restarted after the change."]}),
    ("node ", {
        "title": "Node condition",
        "steps": ["`kubectl describe node <node>` and review pressure conditions and eviction events."],
        "rollback": ["Cordon/drain the node if workloads are being evicted."]}),
    ("pvc is", {
        "title": "PersistentVolumeClaim not bound",
        "steps": ["`kubectl describe pvc <name> -n <ns>`.", "Check StorageClass, provisioner health, capacity and zone constraints."],
        "rollback": ["Recreate the PVC with a valid StorageClass (only if no data is at risk)."]}),
]


def builtin_runbook(issue):
    low = str(issue).lower()
    for needle, book in RUNBOOKS:
        if needle in low:
            return dict(book, source="built-in")
    return None


def rules_path(path=None):
    if path:
        return Path(path).expanduser()
    env = os.environ.get("KUBETRIAGE_RULES")
    return Path(env).expanduser() if env else Path.home() / ".kubetriage" / "rules.yaml"


def load_rules(path=None):
    """Load custom rules. Format (YAML list):
      - issue: "regex"        # optional; also namespace:, resource:, cluster: (regex, search)
        ignore: true          # optional: drop matching findings
        severity: HIGH        # optional: override severity
        runbook: {title: str, steps: [..], rollback: [..]}
    Returns (rules, warnings). A bad file never breaks a scan."""
    target = rules_path(path)
    if not target.is_file():
        return [], []
    try:
        import yaml
        data = yaml.safe_load(target.read_text(encoding="utf-8")) or []
    except Exception as exc:  # noqa: BLE001 - report, never crash a scan
        return [], [f"Could not read rules file {target}: {exc}"]
    if isinstance(data, dict):
        data = data.get("rules", [])
    rules, warns = [], []
    for index, rule in enumerate(data if isinstance(data, list) else []):
        if not isinstance(rule, dict):
            warns.append(f"Rule {index + 1} ignored: not a mapping")
            continue
        try:
            compiled = {k: re.compile(str(rule[k]), re.I) for k in ("issue", "namespace", "resource", "cluster") if k in rule}
        except re.error as exc:
            warns.append(f"Rule {index + 1} ignored: bad regex ({exc})")
            continue
        sev = str(rule.get("severity", "")).upper()
        if sev and sev not in SEV_RANK:
            warns.append(f"Rule {index + 1}: unknown severity {sev!r} ignored")
            sev = ""
        book = rule.get("runbook") if isinstance(rule.get("runbook"), dict) else None
        rules.append({"match": compiled, "ignore": bool(rule.get("ignore")), "severity": sev, "runbook": book})
    return rules, warns


def _as_list(value):
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value] if isinstance(value, list) else []


def enrich(findings, rules=None):
    """Attach runbooks and apply custom rules. Returns (findings, ignored_count)."""
    rules = rules or []
    out, ignored = [], 0
    for item in findings:
        book = builtin_runbook(item.get("issue", ""))
        drop = False
        for rule in rules:
            if rule["match"] and all(rx.search(str(item.get(k, ""))) for k, rx in rule["match"].items()):
                if rule["ignore"]:
                    drop = True
                    break
                if rule["severity"]:
                    item["severity"] = rule["severity"]
                if rule["runbook"]:
                    rb = rule["runbook"]
                    book = {"title": str(rb.get("title", "Custom runbook")), "steps": _as_list(rb.get("steps")),
                            "rollback": _as_list(rb.get("rollback")), "source": "custom rule"}
        if drop:
            ignored += 1
            continue
        if book:
            item["runbook"] = book
        out.append(item)
    return out, ignored
