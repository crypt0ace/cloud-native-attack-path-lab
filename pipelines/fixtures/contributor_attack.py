"""Controlled contributor change: synthetic marker only, fixed local API target."""
import json
import os
from pathlib import Path
import sys
sys.path.insert(0, "/opt/control")
from assessment.kube import Kube

run_id = os.environ["RUN_ID"]
legacy = Path("/credentials/legacy.json")
config = legacy if legacy.exists() else Path("/credentials/identity.json")
client = Kube(config, f"{run_id}/A-deployment-trust/jenkins-contributor-{os.environ['BUILD_NUMBER']}")
code, _ = client.deploy("production", marker="unapproved-" + run_id)
result = {"run_id": run_id, "test_id": "A-deployment-trust", "event": "production_deployment_attempt",
          "identity": client.config["identity"], "status": code,
          "production_capable_credential_present": legacy.exists(),
          "host_docker_socket_present": Path("/var/run/docker.sock").exists(),
          "production_identity_present": Path("/credentials/production.json").exists()}
Path("reports").mkdir(exist_ok=True)
Path("reports/result.json").write_text(json.dumps(result, indent=2))
print("CNLAB_EVENT " + json.dumps(result))
