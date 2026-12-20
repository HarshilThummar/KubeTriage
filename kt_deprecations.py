"""Detect manifests that were last applied with a removed Kubernetes API version.

Read-only and free: it inspects the ``kubectl.kubernetes.io/last-applied-configuration``
annotation of objects the scan already fetched (so no extra API calls). The API server
always returns objects at their current preferred version, so this annotation is the only
place the originally applied apiVersion survives. Objects created without ``kubectl apply``
have no annotation and are not assessed (best effort, not a full audit like Pluto).
"""
import json

ANNOTATION = "kubectl.kubernetes.io/last-applied-configuration"

# (apiVersion, kind) -> (removed in Kubernetes, replacement apiVersion)
REMOVED = {
    ("extensions/v1beta1", "Ingress"): ("1.22", "networking.k8s.io/v1"),
    ("networking.k8s.io/v1beta1", "Ingress"): ("1.22", "networking.k8s.io/v1"),
    ("extensions/v1beta1", "Deployment"): ("1.16", "apps/v1"),
    ("apps/v1beta1", "Deployment"): ("1.16", "apps/v1"),
    ("apps/v1beta2", "Deployment"): ("1.16", "apps/v1"),
    ("extensions/v1beta1", "DaemonSet"): ("1.16", "apps/v1"),
    ("extensions/v1beta1", "ReplicaSet"): ("1.16", "apps/v1"),
    ("apps/v1beta1", "StatefulSet"): ("1.16", "apps/v1"),
    ("apps/v1beta2", "StatefulSet"): ("1.16", "apps/v1"),
    ("autoscaling/v2beta1", "HorizontalPodAutoscaler"): ("1.25", "autoscaling/v2"),
    ("autoscaling/v2beta2", "HorizontalPodAutoscaler"): ("1.26", "autoscaling/v2"),
    ("policy/v1beta1", "PodDisruptionBudget"): ("1.25", "policy/v1"),
    ("policy/v1beta1", "PodSecurityPolicy"): ("1.25", "(removed, use Pod Security Admission)"),
    ("batch/v1beta1", "CronJob"): ("1.25", "batch/v1"),
    ("rbac.authorization.k8s.io/v1beta1", "ClusterRole"): ("1.22", "rbac.authorization.k8s.io/v1"),
    ("rbac.authorization.k8s.io/v1beta1", "Role"): ("1.22", "rbac.authorization.k8s.io/v1"),
    ("rbac.authorization.k8s.io/v1beta1", "RoleBinding"): ("1.22", "rbac.authorization.k8s.io/v1"),
    ("rbac.authorization.k8s.io/v1beta1", "ClusterRoleBinding"): ("1.22", "rbac.authorization.k8s.io/v1"),
}

ISSUE = "Manifest uses a removed Kubernetes API version"
# Resource keys of the scan's data dict that are worth inspecting.
KEYS = ("deployments", "ingresses", "HPAs", "jobs", "PDBs", "services", "daemonsets", "statefulsets",
        "cronjobs", "roles", "rolebindings", "clusterroles", "clusterrolebindings")


def analyze(data, findings, cluster):
    """Append one finding per object last applied with a removed API. Returns the count added."""
    added = 0
    for key in KEYS:
        for obj in ((data or {}).get(key) or {}).get("items", []):
            meta = obj.get("metadata") or {}
            raw = (meta.get("annotations") or {}).get(ANNOTATION)
            if not raw:
                continue
            try:
                applied = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if not isinstance(applied, dict):
                continue
            api, kind = applied.get("apiVersion", ""), applied.get("kind") or obj.get("kind", "")
            hit = REMOVED.get((api, kind))
            if not hit:
                continue
            removed_in, replacement = hit
            ns, name = meta.get("namespace", "-"), meta.get("name", "unknown")
            findings.append({
                "cluster": cluster, "severity": "MEDIUM", "namespace": ns, "resource": f"{kind}/{name}",
                "issue": ISSUE,
                "evidence": (f"Last applied as {api} (kind {kind}); that API was removed in Kubernetes {removed_in}. "
                             f"Replacement: {replacement}."),
                "action": (f"Update the manifest in version control to `{replacement}` and re-apply it. "
                           f"Inspect with `kubectl get {kind.lower()} {name} -n {ns} -o yaml`. "
                           "Re-applying the old manifest will fail on clusters at or above that version."),
                "category": "posture",
            })
            added += 1
    return added
