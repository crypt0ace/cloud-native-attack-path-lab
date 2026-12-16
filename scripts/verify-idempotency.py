#!/usr/bin/env python3
"""Live repeat setup/deploy and prove kubeconfig tampering blocks teardown."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab


def snapshot():
    return {
        "nodes": sorted(node["Id"] for node in lab.owned_nodes()),
        "registry": lab.labeled("container", lab.REGISTRY)["Id"],
        "pods": {env: json.loads(lab.kube("-n", env, "get", "pods", "-l", "app=enterprise-records",
                                          "-o", "json", capture=True))["items"][0]["metadata"]["uid"]
                 for env in lab.ENVIRONMENTS},
    }


before = snapshot()
lab.up()
lab.deploy()
assert before == snapshot(), "Repeated setup changed node, registry, or application pod identity"
print("PASS: repeated up/deploy retained all node, registry and pod IDs", flush=True)
original = lab.KUBECONFIG.read_text()
try:
    lab.KUBECONFIG.write_text(original.replace(lab.CONTEXT, "kind-unrelated"))
    result = subprocess.run([sys.executable, str(lab.ROOT / "scripts/lab.py"), "down"], text=True, capture_output=True)
    assert result.returncode != 0
    assert "unexpected context" in result.stderr, result.stderr
    assert sorted(node["Id"] for node in lab.owned_nodes()) == before["nodes"]
    assert lab.labeled("container", lab.REGISTRY)["Id"] == before["registry"]
    print("PASS: altered kubeconfig context blocked live teardown before deletion", flush=True)
finally:
    lab.KUBECONFIG.write_text(original)
    lab.KUBECONFIG.chmod(0o600)
(lab.ROOT / "evidence/task-01/idempotency-identities.json").write_text(json.dumps(before, indent=2) + "\n")
