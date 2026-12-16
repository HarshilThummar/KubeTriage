import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import kt_ai  # noqa: E402
import kt_insights  # noqa: E402
import kt_notify  # noqa: E402
import kt_store  # noqa: E402


def F(res, issue="Container keeps restarting", sev="HIGH", ns="prod", ev="e", cluster="c1"):
    return {"cluster": cluster, "namespace": ns, "resource": res, "issue": issue, "severity": sev,
            "evidence": ev, "action": "do `kubectl get pods`"}


class StoreTests(unittest.TestCase):
    def test_diff_new_resolved_persisting(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "h.db")
            a, b = F("Pod/a-1", ev="old evidence"), F("Pod/b-1")
            self.assertIsNone(kt_store.track([a, b], "s", db))
            diff = kt_store.track([F("Pod/b-1"), F("Pod/c-1")], "s", db)
            self.assertEqual([len(diff["new"]), len(diff["resolved"]), len(diff["persisting"])], [1, 1, 1])
            self.assertEqual(diff["resolved"][0]["evidence"], "old evidence")  # preserved
            self.assertEqual(diff["new"][0]["status"], "new")
            self.assertEqual(len(kt_store.trend("s", db)), 2)

    def test_scopes_isolated_and_retention(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "h.db")
            kt_store.track([F("Pod/a")], "one", db)
            self.assertIsNone(kt_store.track([F("Pod/a")], "two", db))
            kt_store.RETENTION_SCANS = 3
            try:
                for _ in range(6):
                    kt_store.track([F("Pod/a")], "one", db)
                self.assertEqual(len(kt_store.trend("one", db)), 3)
            finally:
                kt_store.RETENTION_SCANS = 200


class InsightTests(unittest.TestCase):
    def test_grouping_by_image_and_workload(self):
        ev = 'Failed to pull image "reg/app:bad": not found'
        fs = [F(f"Pod/web-5d8f9c7b6-x{i}ab1", "Image pull failed", ev=ev) for i in range(3)]
        fs.append(F("Pod/other-abcde", "Image pull failed", ev='Failed to pull image "reg/zzz:1"'))
        inc = kt_insights.group_incidents(fs)
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["count"], 3)
        self.assertIn("reg/app:bad", inc[0]["cause"])

    def test_builtin_runbooks_cover_known_issues(self):
        for issue in ["Image pull failed", "Container was terminated for using too much memory",
                      "Service has no ready endpoints", "Deployment rollout is stuck", "Job failed",
                      "Node is not Ready", "PVC is Pending", "Pod is Pending (Unschedulable)"]:
            self.assertTrue(kt_insights.builtin_runbook(issue), issue)

    def test_custom_rules(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.yaml"
            p.write_text("- issue: 'restarting'\n  namespace: '^dev$'\n  ignore: true\n"
                         "- issue: 'restarting'\n  severity: CRITICAL\n  runbook: {title: Mine, steps: [a], rollback: [b]}\n"
                         "- issue: '('\n")
            rules, warns = kt_insights.load_rules(p)
            self.assertEqual(len(rules), 2)
            self.assertTrue(warns)
            out, ignored = kt_insights.enrich([F("Pod/a", ns="dev"), F("Pod/b", ns="prod")], rules)
            self.assertEqual(ignored, 1)
            self.assertEqual(out[0]["severity"], "CRITICAL")
            self.assertEqual(out[0]["runbook"]["title"], "Mine")

    def test_bad_rules_file_never_raises(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.yaml"
            p.write_text("{{{ not yaml")
            self.assertEqual(kt_insights.load_rules(p)[0], [])


class Hook(BaseHTTPRequestHandler):
    bodies = []

    def do_POST(self):
        Hook.bodies.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class NotifyAiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Hook)
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_threshold_and_summary_has_no_evidence(self):
        fs = [F("Pod/a", sev="CRITICAL", ev="SECRET-EVIDENCE"), F("Pod/b", sev="LOW")]
        fs[0]["status"] = "new"
        self.assertEqual(len(kt_notify.alert_items(fs, "CRITICAL")), 1)
        self.assertEqual(kt_notify.alert_items(fs, "CRITICAL", only_new=True)[0]["resource"], "Pod/a")
        self.assertNotIn("SECRET-EVIDENCE", kt_notify.build_summary(fs, "c1"))

    def test_webhook_requires_https(self):
        with self.assertRaises(ValueError):
            kt_notify.send_slack("http://example.com/x", "hi")

    def test_slack_post(self):
        Hook.bodies.clear()
        kt_notify.send_slack(self.url, "hello", allow_http=True)
        self.assertEqual(json.loads(Hook.bodies[0])["text"], "hello")

    def test_ai_anonymises_and_restores(self):
        Hook.bodies.clear()
        item = F("Pod/secret-app-1", ns="payments", ev="pod secret-app-1 in payments failed")
        item["logs"] = "LOGLINE"
        prompt, anon = kt_ai.build_prompt([item])
        for leaked in ("payments", "secret-app-1", "LOGLINE"):
            self.assertNotIn(leaked, prompt)
        self.assertEqual(anon.restore("check RES_1 in NS_1"), "check secret-app-1 in payments")

    def test_ai_openai_call_against_mock(self):
        class H2(Hook):
            def do_POST(self):
                Hook.bodies.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"message": {"content": "Look at RES_1"}}]}).encode())
        srv = HTTPServer(("127.0.0.1", 0), H2)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            Hook.bodies.clear()
            out = kt_ai.explain([F("Pod/my-pod")], "openai", api_key="k", base_url=f"http://127.0.0.1:{srv.server_port}")
            self.assertEqual(out, "Look at my-pod")
            self.assertNotIn("my-pod", Hook.bodies[0])
        finally:
            srv.shutdown()

    def test_ai_requires_key(self):
        import os
        os.environ.pop("OPENAI_API_KEY", None)
        with self.assertRaises(RuntimeError):
            kt_ai.explain([F("Pod/a")], "openai")


if __name__ == "__main__":
    unittest.main()
