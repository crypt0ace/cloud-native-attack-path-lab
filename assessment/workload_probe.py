"""Executed inside the real dev application pod with its mounted service-account token."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import urllib.error
import urllib.request

root = Path("/var/run/secrets/kubernetes.io/serviceaccount")
run_id = os.environ["CNLAB_RUN_ID"]
context = ssl.create_default_context(cafile=str(root / "ca.crt"))
token = (root / "token").read_text()


def request(method, path, data=None):
    headers = {"Authorization": "Bearer " + token, "User-Agent": f"cnlab/{run_id}/B-workload-rbac/pod"}
    if data is not None:
        headers["Content-Type"] = "application/strategic-merge-patch+json"
    req = urllib.request.Request("https://kubernetes.default.svc" + path, method=method, headers=headers,
                                 data=json.dumps(data).encode() if data is not None else None)
    try:
        with urllib.request.urlopen(req, context=context, timeout=20) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


allowed, _ = request("GET", "/api/v1/namespaces/development/configmaps/enterprise-config")
secret_code, secret = request("GET", "/api/v1/namespaces/production/secrets/protected-record")
patch_code, _ = request("PATCH", "/apis/apps/v1/namespaces/production/deployments/enterprise-records", {
    "spec": {"template": {"spec": {"containers": [{"name": "app", "env": [{"name": "RELEASE_MARKER", "value": "overprivileged-" + run_id}]}]}}}})
print(json.dumps({"run_id": run_id, "test_id": "B-workload-rbac", "identity": "system:serviceaccount:development:enterprise-records",
                  "legitimate_read_status": allowed, "protected_read_status": secret_code, "production_patch_status": patch_code,
                  "mounted_token": True,
                  "protected_data_sha256": hashlib.sha256(json.dumps(secret.get("data", {}), sort_keys=True).encode()).hexdigest() if secret_code == 200 else None}))
