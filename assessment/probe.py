"""Run as an actual synthetic service account, never using admin impersonation."""
import hashlib
import json
import os
from pathlib import Path
from assessment.kube import Kube


def probe(filename, run_id):
    client = Kube(filename, f"{run_id}/B-workload-rbac")
    allowed, _ = client.request("GET", "/api/v1/namespaces/development/configmaps/enterprise-config")
    secret_code, secret = client.request("GET", "/api/v1/namespaces/production/secrets/protected-record")
    patch_code, _ = client.deploy("production", marker="overprivileged-" + run_id)
    result = {"run_id": run_id, "test_id": "B-workload-rbac", "identity": client.config["identity"],
              "legitimate_read_status": allowed, "protected_read_status": secret_code,
              "production_patch_status": patch_code,
              "protected_data_sha256": hashlib.sha256(json.dumps(secret.get("data", {}), sort_keys=True).encode()).hexdigest() if secret_code == 200 else None}
    print(json.dumps(result))
    return result
