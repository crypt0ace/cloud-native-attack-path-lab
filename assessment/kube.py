"""Minimal Kubernetes JSON client; accepts only this lab's internal API endpoint."""
import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.request

SERVER = "https://cloud-native-lab-control-plane:6443"
DEPLOYMENT = "enterprise-records"


class Kube:
    def __init__(self, filename, correlation="manual"):
        self.config = json.loads(Path(filename).read_text())
        if self.config["server"] != SERVER or not self.config.get("lab_id"):
            raise ValueError("Credential target is not the dedicated local laboratory")
        self.context = ssl.create_default_context(cadata=base64.b64decode(self.config["ca"]).decode())
        self.user_agent = f"cnlab/{correlation}"

    def request(self, method, path, body=None):
        if not path.startswith(("/api/v1/", "/apis/apps/v1/")):
            raise ValueError("Only the lab's namespaced core/apps APIs are supported")
        headers = {"Authorization": "Bearer " + self.config["token"], "User-Agent": self.user_agent}
        if body is not None:
            headers["Content-Type"] = "application/strategic-merge-patch+json" if method == "PATCH" else "application/json"
        request = urllib.request.Request(SERVER + path, data=json.dumps(body).encode() if body is not None else None,
                                         headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=30) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def get(self, path):
        code, data = self.request("GET", path)
        if code != 200:
            raise RuntimeError(f"GET {path}: HTTP {code}")
        return data

    def deploy(self, namespace, image=None, marker=None):
        if namespace not in ("development", "production"):
            raise ValueError("Refusing a namespace outside the laboratory")
        path = f"/apis/apps/v1/namespaces/{namespace}/deployments/{DEPLOYMENT}"
        container = {"name": "app"}
        if image:
            if not image.startswith("localhost:15000/enterprise-records@sha256:") or len(image.split("sha256:")[-1]) != 64:
                raise ValueError("Only immutable project registry artifacts are allowed")
            container["image"] = image
        if marker:
            container["env"] = [{"name": "RELEASE_MARKER", "value": marker}]
        code, data = self.request("PATCH", path, {"spec": {"template": {"spec": {"containers": [container]}}}})
        return code, data

    def wait(self, namespace, timeout=600):
        path = f"/apis/apps/v1/namespaces/{namespace}/deployments/{DEPLOYMENT}"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            deployment = self.get(path)
            status = deployment.get("status", {})
            if (status.get("observedGeneration", 0) >= deployment["metadata"]["generation"]
                and status.get("updatedReplicas") == 1 and status.get("availableReplicas") == 1
                and status.get("replicas") == 1):
                return deployment
            time.sleep(3)
        raise RuntimeError(f"Deployment did not converge: {namespace}")


def snapshot(filename):
    client = Kube(filename, "observer/snapshot")
    result = {"identity": client.config["identity"], "environments": {}}
    for namespace, port in (("development", 30080), ("production", 30081)):
        deployment = client.get(f"/apis/apps/v1/namespaces/{namespace}/deployments/{DEPLOYMENT}")
        template = deployment["spec"]["template"]["spec"]
        container = template["containers"][0]
        pods = client.get(f"/api/v1/namespaces/{namespace}/pods?labelSelector=app%3Denterprise-records")["items"]
        with urllib.request.urlopen(f"http://cloud-native-lab-worker:{port}/version", timeout=10) as response:
            application = json.load(response)
        result["environments"][namespace] = {
            "image": container["image"], "uid": deployment["metadata"]["uid"],
            "generation": deployment["metadata"]["generation"],
            "marker": next((e["value"] for e in container.get("env", []) if e["name"] == "RELEASE_MARKER"), "baseline"),
            "application": application, "available": deployment.get("status", {}).get("availableReplicas", 0),
            "automount": template.get("automountServiceAccountToken", True),
            "securityContext": container["securityContext"],
            "pod_uids": [pod["metadata"]["uid"] for pod in pods if not pod["metadata"].get("deletionTimestamp")],
        }
    protected = client.get("/api/v1/namespaces/production/secrets/protected-record")
    result["protected_sha256"] = hashlib.sha256(json.dumps(protected["data"], sort_keys=True).encode()).hexdigest()
    return result
