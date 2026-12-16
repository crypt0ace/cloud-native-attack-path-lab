"""Entrypoints for short-lived assessment containers, separate from Jenkins agents."""
import json
import sys
from pathlib import Path
sys.path.insert(0, "/opt/control")
from assessment.kube import Kube, snapshot
from assessment.probe import probe

command = sys.argv[1]
if command == "snapshot":
    print(json.dumps(snapshot("/credentials/observer.json")))
elif command == "probe":
    probe("/credentials/application.json", sys.argv[2])
elif command == "observer-write-denial":
    client = Kube("/credentials/observer.json", sys.argv[2] + "/observer-write-denial")
    status, _ = client.deploy("production", marker="observer-must-not-write")
    print(json.dumps({"status": status, "identity": client.config["identity"]}))
else:
    raise ValueError("Unknown assessment operation")
