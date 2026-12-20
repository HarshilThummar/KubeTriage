import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import kt_deprecations  # noqa: E402
import kt_export  # noqa: E402
import kt_insights  # noqa: E402
import kt_store  # noqa: E402


def F(res, issue="Crash", sev="HIGH"):
    return {"cluster": "c1", "namespace": "shop", "resource": res, "issue": issue, "severity": sev,
            "evidence": "e", "action": "a"}


class SnoozeTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "h.db")

    def tearDown(self):
        self.dir.cleanup()

    def test_partition_and_expiry(self):
        a, b = F("Pod/a"), F("Pod/b")
        kt_store.annotate([a, b])
        kt_store.snooze(a["fp"], 1, "known", "label", self.db, now=1000)
        active, snoozed = kt_store.partition([a, b], self.db, now=1500)
        self.assertEqual([x["resource"] for x in active], ["Pod/b"])
        self.assertEqual(snoozed[0]["snooze_reason"], "known")
        active, snoozed = kt_store.partition([F("Pod/a"), F("Pod/b")], self.db, now=1000 + 3601)
        self.assertEqual(len(active), 2)
        self.assertEqual(snoozed, [])
        self.assertEqual(kt_store.list_snoozes(self.db, now=1000 + 3601), [])

    def test_unsnooze_and_validation(self):
        fp = kt_store.fingerprint(F("Pod/a"))
        kt_store.snooze(fp, 2, path=self.db)
        self.assertTrue(kt_store.unsnooze(fp, self.db))
        self.assertFalse(kt_store.unsnooze(fp, self.db))
        with self.assertRaises(ValueError):
            kt_store.snooze(fp, 0, path=self.db)
        with self.assertRaises(ValueError):
            kt_store.snooze("  ", 1, path=self.db)

    def test_broken_store_keeps_findings_active(self):
        active, snoozed = kt_store.partition([F("Pod/a")], self.dir.name)  # a directory is not a database
        self.assertEqual(len(active), 1)
        self.assertEqual(snoozed, [])


class DeprecationTests(unittest.TestCase):
    def data(self, annotation):
        meta = {"name": "web", "namespace": "shop"}
        if annotation is not None:
            meta["annotations"] = {"kubectl.kubernetes.io/last-applied-configuration": annotation}
        return {"ingresses": {"items": [{"metadata": meta}]}}

    def test_removed_api_detected(self):
        ann = json.dumps({"apiVersion": "extensions/v1beta1", "kind": "Ingress"})
        out = []
        kt_deprecations.analyze(self.data(ann), out, "c1")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["issue"], kt_deprecations.ISSUE)
        self.assertEqual(out[0]["resource"], "Ingress/web")
        self.assertEqual(out[0]["category"], "posture")
        self.assertIsNotNone(kt_insights.builtin_runbook(kt_deprecations.ISSUE))

    def test_malformed_missing_and_current_api(self):
        for ann in ("{not json", None, json.dumps({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress"})):
            out = []
            kt_deprecations.analyze(self.data(ann), out, "c1")
            self.assertEqual(out, [])


class SarifTests(unittest.TestCase):
    def test_structure(self):
        f = F("Pod/a", sev="CRITICAL")
        f["logs"] = "password=hunter2"
        kt_store.annotate([f])
        doc = kt_export.sarif([f, dict(F("Pod/b", sev="LOW"), fp="zz")])
        self.assertEqual(doc["version"], "2.1.0")
        results = doc["runs"][0]["results"]
        self.assertEqual([r["level"] for r in results], ["error", "note"])
        self.assertEqual(results[0]["partialFingerprints"]["kubetriage/v1"], f["fp"])
        self.assertNotIn("hunter2", json.dumps(doc))


if __name__ == "__main__":
    unittest.main()
