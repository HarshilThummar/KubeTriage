import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import kt_export  # noqa: E402
import kt_insights  # noqa: E402
import kt_notify  # noqa: E402
import kt_posture  # noqa: E402


def good():
    return {"name": "app", "image": "repo/app:1.2",
            "resources": {"requests": {"cpu": "10m", "memory": "10Mi"}, "limits": {"memory": "50Mi"}},
            "readinessProbe": {"httpGet": {"path": "/"}}, "livenessProbe": {"httpGet": {"path": "/"}}}


def pod(name="web-5c4-abc", ns="shop", owner=("ReplicaSet", "web-5c4"), containers=None, spec_extra=None, phase="Running"):
    meta = {"name": name, "namespace": ns}
    if owner:
        meta["ownerReferences"] = [{"kind": owner[0], "name": owner[1]}]
    spec = {"containers": containers or [good()]}
    spec.update(spec_extra or {})
    return {"metadata": meta, "spec": spec, "status": {"phase": phase}}


def run(pods, ns=None):
    out = []
    kt_posture.analyze_posture({"items": pods}, out, "c1", ns)
    return out


def F(res, issue, sev, cluster="c1"):
    return {"cluster": cluster, "namespace": "shop", "resource": res, "issue": issue, "severity": sev,
            "evidence": "SECRET-EVIDENCE", "action": "x"}


class PostureTests(unittest.TestCase):
    def test_clean_pod_has_no_findings(self):
        self.assertEqual(run([pod()]), [])

    def test_all_checks_fire(self):
        bad = {"name": "app", "image": "nginx:latest",
               "securityContext": {"privileged": True, "runAsUser": 0, "capabilities": {"add": ["sys_admin"]}}}
        found = run([pod(containers=[bad], spec_extra={"hostNetwork": True, "volumes": [{"name": "v", "hostPath": {"path": "/var/run"}}]})])
        issues = {f["issue"] for f in found}
        self.assertEqual(issues, set(kt_posture.CHECKS))
        self.assertTrue(all(f["category"] == "posture" for f in found))
        self.assertTrue(all(f["resource"] == "Deployment/web" for f in found))

    def test_replicas_aggregate(self):
        bad = {"name": "app", "image": "app:1", "securityContext": {"privileged": True}}
        found = run([pod("web-5c4-a", containers=[bad]), pod("web-5c4-b", containers=[bad])])
        priv = [f for f in found if f["issue"] == "Container runs privileged"]
        self.assertEqual(len(priv), 1)
        self.assertEqual(priv[0]["pods_affected"], 2)

    def test_skips(self):
        bad = {"name": "app", "image": "x:latest"}
        self.assertEqual(run([pod(ns="kube-system", containers=[bad])]), [])
        self.assertEqual(run([pod(phase="Succeeded", containers=[bad])]), [])
        self.assertEqual(run([pod(containers=[bad])], ns="other"), [])

    def test_image_tags(self):
        self.assertFalse(kt_posture._mutable_image("repo/app@sha256:abc"))
        self.assertFalse(kt_posture._mutable_image("repo/app:1.2"))
        self.assertTrue(kt_posture._mutable_image("repo/app"))
        self.assertTrue(kt_posture._mutable_image("localhost:5000/app"))
        self.assertTrue(kt_posture._mutable_image("repo/app:latest"))

    def test_jobs_need_no_probes(self):
        c = good()
        del c["readinessProbe"], c["livenessProbe"]
        self.assertEqual(run([pod("j-1", owner=("Job", "j"), containers=[c])]), [])
        self.assertEqual(len(run([pod(containers=[c])])), 1)

    def test_pod_level_root(self):
        found = run([pod(spec_extra={"securityContext": {"runAsUser": 0}})])
        self.assertEqual([f["issue"] for f in found], ["Container runs as root"])

    def test_runbooks_do_not_collide(self):
        for issue in kt_posture.CHECKS:
            book = kt_insights.builtin_runbook(issue)
            self.assertIsNotNone(book, issue)
        self.assertEqual(kt_insights.builtin_runbook("Container runs privileged")["title"], "Privileged container")
        self.assertEqual(kt_insights.builtin_runbook("No health probes configured")["title"], "Missing readiness/liveness probes")


class ExportTests(unittest.TestCase):
    def test_metrics(self):
        findings = [F("Pod/a", "x", "CRITICAL"), F("Pod/b", "y", "LOW")]
        summaries = [{"context": 'c1', "result": "OK"}, {"context": 'we"ird\nname', "result": "ERROR"}]
        text = kt_export.prometheus_metrics(findings, summaries, now=1700000000)
        self.assertIn('kubetriage_findings{cluster="c1",severity="CRITICAL"} 1', text)
        self.assertIn('kubetriage_health_score{cluster="c1"} 74', text)
        self.assertIn('kubetriage_scan_success{cluster="c1"} 1', text)
        self.assertIn('kubetriage_scan_success{cluster="we\\"ird\\nname"} 0', text)
        self.assertNotIn('kubetriage_health_score{cluster="we', text)
        self.assertIn("kubetriage_last_scan_timestamp_seconds 1700000000", text)

    def test_payload_omits_logs(self):
        f = F("Pod/a", "x", "HIGH")
        f["logs"] = "password=hunter2"
        payload = kt_export.findings_payload([f], [{"context": "c1", "result": "OK"}], "c1", now=0)
        self.assertNotIn("logs", payload["findings"][0])
        self.assertEqual(payload["totals"]["HIGH"], 1)
        json.loads(kt_export.dumps(payload))

    def test_write_atomic(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "sub", "m.prom")
            kt_export.write_atomic(target, "one")
            kt_export.write_atomic(target, "two")
            with open(target) as handle:
                self.assertEqual(handle.read(), "two")
            self.assertEqual(os.listdir(os.path.dirname(target)), ["m.prom"])


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._orig = kt_notify._post
        kt_notify._post = lambda url, payload, **kw: self.calls.append((url, payload, kw)) or 202

    def tearDown(self):
        kt_notify._post = self._orig
        os.environ.pop("KUBETRIAGE_PAGERDUTY_URL", None)

    def test_pagerduty(self):
        out = kt_notify.notify("KubeTriage alert - c1\nTotals: 1 CRITICAL", pagerduty="KEY", severity="CRITICAL",
                               dedup_key="dk", allow_http=True)
        self.assertEqual(out, {"pagerduty": "ok"})
        url, body, kw = self.calls[0]
        self.assertEqual(url, kt_notify.PD_URL)
        self.assertEqual(body["routing_key"], "KEY")
        self.assertEqual(body["dedup_key"], "dk")
        self.assertEqual(body["payload"]["severity"], "critical")
        self.assertTrue(kw["allow_http"])

    def test_pagerduty_url_override_and_error(self):
        os.environ["KUBETRIAGE_PAGERDUTY_URL"] = "http://localhost:1/x"
        kt_notify.send_pagerduty("K", "t")
        self.assertEqual(self.calls[0][0], "http://localhost:1/x")
        kt_notify._post = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        self.assertEqual(kt_notify.notify("t", pagerduty="K"), {"pagerduty": "error: RuntimeError"})

    def test_webhook_payload_has_no_evidence(self):
        findings = [F("Pod/a", "Crash", "CRITICAL"), F("Pod/b", "Low", "LOW")]
        payload = kt_notify.build_payload(findings, "c1", "HIGH")
        self.assertEqual(payload["count"], 1)
        self.assertNotIn("SECRET-EVIDENCE", json.dumps(payload))
        kt_notify.notify("hello", webhook="https://example.invalid/h", payload=payload)
        body = self.calls[0][1]
        self.assertEqual(body["text"], "hello")
        self.assertEqual(body["findings"][0]["issue"], "Crash")

    def test_top_severity(self):
        findings = [F("Pod/a", "x", "HIGH"), F("Pod/b", "y", "CRITICAL")]
        self.assertEqual(kt_notify.top_severity(findings, "HIGH"), "CRITICAL")
        self.assertEqual(kt_notify.top_severity([], "HIGH"), "HIGH")


if __name__ == "__main__":
    unittest.main()
