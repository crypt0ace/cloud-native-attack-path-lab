"""Regression checks for trusted control code; live effects are verified separately."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, "/opt/control")
from assessment.kube import Kube
from assessment.jenkins_client import Jenkins
from detections.rules import detect


class TrustBoundaryTests(unittest.TestCase):
    def test_external_jenkins_is_rejected(self):
        with self.assertRaises(ValueError):
            Jenkins({"username": "synthetic", "password": "synthetic"}, "https://external.example.invalid")

    def test_external_kubernetes_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.json"
            path.write_text(json.dumps({"server": "https://external.example.invalid", "lab_id": "synthetic"}))
            with self.assertRaises(ValueError):
                Kube(path)

    def test_deployer_cannot_select_other_namespace(self):
        client = Kube.__new__(Kube)
        with self.assertRaises(ValueError):
            client.deploy("unrelated", marker="synthetic")

    def test_mutable_artifact_rejected_before_api_request(self):
        client = Kube.__new__(Kube)
        with patch.object(client, "request") as request:
            with self.assertRaises(ValueError):
                client.deploy("production", image="localhost:15000/enterprise-records:mutable")
            request.assert_not_called()

    def test_digest_candidate_failure_is_fail_closed(self):
        from pipelines import work
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            (reports / "release.json").write_text(json.dumps({"job": "trusted-delivery", "digest": "sha256:" + "1" * 64}))
            with patch.object(work, "REPORTS", reports), patch.object(work.urllib.request, "urlopen") as network:
                with self.assertRaises(RuntimeError):
                    work.integrity(True)
                network.assert_not_called()
                self.assertEqual(json.loads((reports / "integrity.json").read_text())["event"], "artifact_integrity_failed")

    def test_fixable_critical_gate_blocks(self):
        from pipelines import work
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "trivy.json"
            report.write_text(json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL", "FixedVersion": "synthetic-fixed"}]}]}))
            with self.assertRaises(RuntimeError):
                work.scan_gate(report)

    def test_missing_scanner_report_is_an_error(self):
        from pipelines import work
        with self.assertRaises(FileNotFoundError):
            work.scan_gate("/nonexistent-lab-scanner-report.json")

    def test_correlation_requires_exact_identifier(self):
        # Unit fixtures are explicitly synthetic; live detection tests use collected records.
        event = {"stage": "ResponseComplete", "auditID": "synthetic-unit-id", "verb": "patch", "objectRef": {"namespace": "production", "resource": "deployments", "name": "enterprise-records"},
                 "user": {"username": "system:serviceaccount:development:contributor"}, "responseStatus": {"code": 403}, "userAgent": "cnlab/abc123/A"}
        builds = [{"url": "http://127.0.0.1:18090/job/contributor-change/1/", "job": "contributor-change", "result": "SUCCESS",
                   "console": 'CNLAB_EVENT {"run_id":"abc123","event":"production_deployment_attempt"}'}]
        hits = detect([event], builds)
        self.assertTrue(hits)
        self.assertTrue(all(h["correlation"] == "confirmed run identifier" for h in hits))
        event["userAgent"] = "cnlab/abc1234/A"
        self.assertTrue(all(h["correlation"] == "uncorrelated API event" for h in detect([event], builds)))


if __name__ == "__main__":
    unittest.main()
