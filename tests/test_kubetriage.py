import unittest
from unittest.mock import patch

import KubeTriage as kt


class TestKubeTriageAnalyzers(unittest.TestCase):
    def test_analyze_pods_init_container_and_unschedulable(self):
        pods = {
            "items": [
                {
                    "metadata": {"name": "api-1", "namespace": "prod"},
                    "status": {
                        "phase": "Pending",
                        "initContainerStatuses": [
                            {
                                "name": "init-db",
                                "restartCount": 2,
                                "state": {
                                    "waiting": {
                                        "reason": "CrashLoopBackOff",
                                        "message": "back-off 10s restarting failed container",
                                    }
                                },
                            }
                        ],
                        "conditions": [
                            {
                                "type": "PodScheduled",
                                "status": "False",
                                "reason": "Unschedulable",
                                "message": "0/3 nodes are available: Insufficient cpu.",
                            }
                        ],
                    },
                }
            ]
        }
        findings = []
        kt.analyze_pods(pods, findings, "prod-ctx")
        issues = [f["issue"] for f in findings]
        self.assertIn("Pod is Pending (Unschedulable)", issues)
        self.assertIn("Container keeps restarting", issues)

    def test_scan_cluster_skips_nodes_on_rbac_forbidden(self):
        def fake_kubectl(_kc, _ctx, args):
            if args[1] == "nodes":
                raise RuntimeError('kubectl failed: Error from server (Forbidden): nodes is forbidden')
            return {"items": []}

        with patch.object(kt, "run_kubectl", side_effect=fake_kubectl):
            findings, counts, warnings = kt.scan_cluster("kc.yaml", "ctx", "ns1", 30)

        self.assertEqual(findings, [])
        self.assertEqual(counts["nodes"], "skipped (no permission)")
        self.assertEqual(len(warnings), 1)

    def test_validate_uploaded_kubeconfig_rejects_exec(self):
        raw = b"""
apiVersion: v1
kind: Config
clusters:
  - name: c1
    cluster:
      server: https://example.com
contexts:
  - name: ctx1
    context:
      cluster: c1
      user: u1
users:
  - name: u1
    user:
      exec:
        command: aws
"""
        with self.assertRaises(RuntimeError) as ctx:
            kt._validate_uploaded_kubeconfig(raw, "bad.yaml")
        self.assertIn("exec credential plugin", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
