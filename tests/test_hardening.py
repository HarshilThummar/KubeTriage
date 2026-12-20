import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import KubeTriage as kt  # noqa: E402
import kt_ai  # noqa: E402
import kt_deprecations  # noqa: E402
import kt_export  # noqa: E402
import kt_netguard  # noqa: E402
import kt_notify  # noqa: E402
import kt_posture  # noqa: E402
import kt_store  # noqa: E402


def F(res, issue="Crash", cluster="c1", sev="HIGH", **extra):
    return {"cluster": cluster, "namespace": "shop", "resource": res, "issue": issue, "severity": sev,
            "evidence": "e", "action": "a", **extra}


class MaskSecretsTests(unittest.TestCase):
    def test_variants(self):
        cases = [
            ('password="hunter2 extra"', "hunter2"),
            ('{"password": "hunter2"}', "hunter2"),
            ("token='abc123'", "abc123"),
            ('api_key = "xyz789"', "xyz789"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA"),
            ("DB_PASSWORD: s3cr3t value", "s3cr3t"),
            ("token=abc123 user=bob", "abc123"),
        ]
        for text, secret in cases:
            self.assertNotIn(secret, kt.mask_secrets(text), text)
        self.assertIn("user=bob", kt.mask_secrets("token=abc123 user=bob"))
        self.assertIn("secretName", kt.mask_secrets("secretName: db-creds"))


class StoreHardeningTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "h.db")

    def tearDown(self):
        self.dir.cleanup()

    def test_reappearing_finding_is_new(self):
        kt_store.track([F("Pod/a")], "s", self.db)
        kt_store.track([], "s", self.db)
        item = F("Pod/a")
        kt_store.track([item], "s", self.db)
        self.assertEqual(item["status"], "new")

    def test_multi_container_fingerprints_and_status(self):
        a, b = F("Pod/x", container="app"), F("Pod/x", container="side")
        self.assertNotEqual(kt_store.fingerprint(a), kt_store.fingerprint(b))
        kt_store.track([a, b], "s", self.db)
        a2, b2 = F("Pod/x", container="app"), F("Pod/x", container="side")
        kt_store.track([a2, b2], "s", self.db)
        self.assertEqual((a2["status"], b2["status"]), ("persisting", "persisting"))

    def test_failed_cluster_findings_are_carried_not_resolved(self):
        kt_store.track([F("Pod/a", cluster="c1"), F("Pod/b", cluster="c2")], "s", self.db)
        diff = kt_store.track([F("Pod/a", cluster="c1")], "s", self.db, clusters=["c1"])
        self.assertEqual(diff["resolved"], [])
        again = kt_store.track([F("Pod/a", cluster="c1"), F("Pod/b", cluster="c2")], "s", self.db)
        self.assertEqual(again["new"], [])

    def test_snooze_validation_and_format_ts(self):
        for bad in (float("inf"), float("nan"), 24 * 366, 0, -1):
            with self.assertRaises(ValueError):
                kt_store.snooze("fp", bad, path=self.db)
        self.assertEqual(kt_store.format_ts(float("inf")), "never")

    def test_partition_clears_stale_snooze_keys(self):
        item = F("Pod/a")
        item.update(snoozed_until=1, snooze_reason="old")
        active, _ = kt_store.partition([item], self.db)
        self.assertNotIn("snoozed_until", active[0])

    def test_filter_diff(self):
        a, b = F("Pod/a"), F("Pod/b")
        diff = {"previous_ts": 1, "new": [a, b], "persisting": [], "resolved": []}
        out = kt_store.filter_diff(diff, [a])
        self.assertEqual([x["resource"] for x in out["new"]], ["Pod/b"])


def make_pod(name="p", phase="Running", waiting=None, created=None, containers=2):
    cs = [{"name": f"c{i}", "restartCount": 0, "ready": False,
           "state": {"waiting": waiting} if waiting else {"running": {}}} for i in range(containers)]
    meta = {"name": name, "namespace": "shop"}
    if created:
        meta["creationTimestamp"] = created
    return {"metadata": meta, "status": {"phase": phase, "containerStatuses": cs}, "spec": {}}


class PodAnalysisTests(unittest.TestCase):
    def run_pods(self, pod):
        out = []
        kt.analyze_pods({"items": [pod]}, out, "c1")
        return out

    def test_container_creating_ignored(self):
        pod = make_pod(phase="Pending", waiting={"reason": "ContainerCreating"},
                       created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual(self.run_pods(pod), [])

    def test_young_pending_not_flagged_old_is_(self):
        young = make_pod(phase="Pending", created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual(self.run_pods(young), [])
        old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertTrue(self.run_pods(make_pod(phase="Pending", created=old)))

    def test_failed_pod_reported(self):
        pod = make_pod(phase="Failed", containers=0)
        pod["status"]["reason"] = "Evicted"
        issues = [f["issue"] for f in self.run_pods(pod)]
        self.assertTrue(any("Failed phase (Evicted)" in i for i in issues), issues)

    def test_cli_detection_with_equals(self):
        self.assertTrue(kt.is_cli_invocation(["--scan=ctx"]))
        self.assertTrue(kt.is_cli_invocation(["-h"]))
        self.assertFalse(kt.is_cli_invocation([]))


class NetguardTests(unittest.TestCase):
    def test_rejections(self):
        for url in ("https://127.0.0.1/x", "https://10.0.0.5/x", "https://169.254.169.254/x",
                    "https://[::1]/x", "https://metadata.google.internal/x", "https://localhost/x"):
            with self.assertRaises(ValueError, msg=url):
                kt_netguard.check_url(url)
        with self.assertRaises(ValueError):
            kt_netguard.check_url("http://8.8.8.8/x")

    def test_public_ok_and_local_allowed_but_not_metadata(self):
        self.assertTrue(kt_netguard.check_url("https://8.8.8.8/x"))
        self.assertTrue(kt_netguard.check_url("http://127.0.0.1:11434", ("http",), allow_local=True))
        with self.assertRaises(ValueError):
            kt_netguard.check_url("http://169.254.169.254", ("http",), allow_local=True)

    def test_opt_out(self):
        with mock.patch.dict(os.environ, {"KUBETRIAGE_ALLOW_PRIVATE_URLS": "1"}):
            self.assertTrue(kt_netguard.check_url("https://10.0.0.5/x"))

    def test_ai_and_webhook_reject_private(self):
        with self.assertRaises(RuntimeError):
            kt_ai.explain([F("Pod/a")], "openai", api_key="k", base_url="https://10.0.0.5")
        with self.assertRaises(RuntimeError):
            kt_ai.explain([F("Pod/a")], "ollama", base_url="http://169.254.169.254")
        with self.assertRaises(ValueError):
            kt_notify.send_slack("https://169.254.169.254/hook", "hi")

    def test_uploaded_kubeconfig_private_server_rejected(self):
        text = ("apiVersion: v1\nkind: Config\nclusters:\n- name: a\n  cluster:\n    server: https://169.254.169.254\n"
                "contexts:\n- name: a\n  context: {cluster: a, user: u}\nusers:\n- name: u\n  user: {token: x}\n")
        with self.assertRaises(RuntimeError):
            kt._validate_uploaded_kubeconfig(text.encode(), "up.yaml")


class KubectlCacheTests(unittest.TestCase):
    def test_dir_and_cache_trust(self):
        with tempfile.TemporaryDirectory() as d:
            bin_dir = Path(d) / "bin"
            bin_dir.mkdir(mode=0o700)
            target = bin_dir / "kubectl"
            target.write_bytes(b"binary")
            target.chmod(0o700)
            self.assertTrue(kt._dir_trusted(bin_dir))
            self.assertFalse(kt._cache_trusted(bin_dir, target))  # no recorded digest
            import hashlib
            kt._digest_file(target).write_text(hashlib.sha256(b"binary").hexdigest())
            self.assertTrue(kt._cache_trusted(bin_dir, target))
            target.write_bytes(b"tampered")
            self.assertFalse(kt._cache_trusted(bin_dir, target))
            bin_dir.chmod(0o777)
            self.assertFalse(kt._dir_trusted(bin_dir))

    def test_cache_dir_override_and_timeout(self):
        with mock.patch.dict(os.environ, {"KUBETRIAGE_BIN_DIR": "/tmp/xx-kt"}):
            self.assertEqual(kt.kubectl_cache_dir(), Path("/tmp/xx-kt"))
        with mock.patch.dict(os.environ, {"KUBETRIAGE_KUBECTL_TIMEOUT": "120"}):
            self.assertEqual(kt.kubectl_timeout(), 120)
        with mock.patch.dict(os.environ, {"KUBETRIAGE_KUBECTL_TIMEOUT": "junk"}):
            self.assertEqual(kt.kubectl_timeout(), 45)


class PostureAndExportTests(unittest.TestCase):
    def pod(self, owner_rs="web-abc12", init=False):
        spec = {"containers": [{"name": "app", "image": "x:1"}]}
        if init:
            spec["initContainers"] = [{"name": "setup", "image": "x:latest",
                                       "securityContext": {"privileged": True}}]
        return {"metadata": {"name": "web-abc12-1", "namespace": "shop",
                             "ownerReferences": [{"kind": "ReplicaSet", "name": owner_rs}]},
                "status": {"phase": "Running"}, "spec": spec}

    def test_init_containers_checked(self):
        out = []
        kt_posture.analyze_posture({"items": [self.pod(init=True)]}, out, "c1")
        self.assertTrue(any("init setup" in f["evidence"] and f["issue"] == "Container runs privileged" for f in out))

    def test_replicaset_owner_resolution(self):
        rs = {"items": [{"metadata": {"name": "web-abc12", "namespace": "shop"}}]}  # standalone
        out = []
        kt_posture.analyze_posture({"items": [self.pod()]}, out, "c1", replicasets=rs)
        self.assertTrue(all(f["resource"] == "ReplicaSet/web-abc12" for f in out))
        rs2 = {"items": [{"metadata": {"name": "web-abc12", "namespace": "shop",
                                       "ownerReferences": [{"kind": "Deployment", "name": "api"}]}}]}
        out = []
        kt_posture.analyze_posture({"items": [self.pod()]}, out, "c1", replicasets=rs2)
        self.assertTrue(all(f["resource"] == "Deployment/api" for f in out))

    def test_deprecated_cronjob_detected(self):
        import json
        applied = json.dumps({"apiVersion": "batch/v1beta1", "kind": "CronJob"})
        meta = {"name": "nightly", "namespace": "shop", "annotations": {kt_deprecations.ANNOTATION: applied}}
        data = {"cronjobs": {"items": [{"kind": "CronJob", "metadata": meta}]}}
        out = []
        kt_deprecations.analyze(data, out, "c1")
        self.assertEqual(len(out), 1)

    def test_sarif_physical_location(self):
        doc = kt_export.sarif([F("Pod/a b")])
        loc = doc["runs"][0]["results"][0]["locations"][0]
        self.assertTrue(loc["physicalLocation"]["artifactLocation"]["uri"].startswith("k8s/c1/shop/"))
        self.assertNotIn(" ", loc["physicalLocation"]["artifactLocation"]["uri"])
        self.assertEqual(loc["physicalLocation"]["region"]["startLine"], 1)


if __name__ == "__main__":
    unittest.main()
