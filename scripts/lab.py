#!/usr/bin/env python3
"""Small, project-scoped lifecycle interface. Never reads the default kubeconfig."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".state"
TOOLS = ROOT / ".tools"
CLUSTER = "cloud-native-lab"
CONTEXT = "kind-cloud-native-lab"
NETWORK = "cloud-native-lab"
REGISTRY = "cloud-native-lab-registry"
OWNER = "cloud-native-attack-path-lab"
LABEL = "lab.cloud-native.owner"
KUBECONFIG = STATE / "kubeconfig"
IMAGE = "localhost:15000/enterprise-records:0.1.0"
ENVIRONMENTS = ("development", "production")
PORTS = (16443, 15000, 18080, 18081)


def run(*args, capture=False, data=None, check=True, env=None):
    result = subprocess.run([str(a) for a in args], cwd=ROOT, text=True,
                            input=data, capture_output=capture, check=False, env=env)
    if check and result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(map(str, args))}\n"
                           f"{result.stderr or ''}")
    return result.stdout.strip() if capture else result


def tool(name):
    local = TOOLS / name
    found = local if local.exists() else shutil.which(name)
    if not found:
        raise RuntimeError(f"Missing {name}. Run make bootstrap (project-local installation).")
    return str(found)


def versions():
    return json.loads((ROOT / "infra/versions.json").read_text())


def docker_json(*args):
    return json.loads(run("docker", *args, capture=True))


def exists(kind, name):
    return bool(json.loads(run("docker", kind, "inspect", name, check=False, capture=True) or "[]"))


def labeled(kind, name):
    obj = docker_json(kind, "inspect", name)[0]
    labels = obj.get("Config", {}).get("Labels", {}) if kind == "container" else obj.get("Labels", {})
    if labels.get(LABEL) != str(ROOT):
        raise RuntimeError(f"Refusing to use unrelated {kind} named {name} (ownership mismatch).")
    return obj


def nodes():
    ids = run("docker", "ps", "-aq", "--filter", f"label=io.x-k8s.kind.cluster={CLUSTER}", capture=True)
    return docker_json("inspect", *ids.split()) if ids else []


def owned_nodes():
    actual = nodes()
    if actual:
        path = STATE / "owner.json"
        if not path.exists():
            raise RuntimeError("Cluster name already exists without this project's ownership record.")
        saved = json.loads(path.read_text())
        if saved.get("root") != str(ROOT) or set(saved.get("node_ids", [])) != {n["Id"] for n in actual}:
            raise RuntimeError("Cluster ownership record does not match running containers; refusing operation.")
    return actual


def verify_context():
    owned = owned_nodes()
    if len(owned) != 2:
        raise RuntimeError("Expected two owned cluster nodes. Run make up.")
    config = json.loads(run(tool("kubectl"), "--kubeconfig", KUBECONFIG,
                            "config", "view", "--minify", "-o", "json", capture=True))
    if config.get("current-context") != CONTEXT:
        raise RuntimeError("Dedicated kubeconfig has an unexpected context; refusing operation.")
    if config["clusters"][0]["cluster"]["server"] != "https://127.0.0.1:16443":
        raise RuntimeError("Dedicated kubeconfig has an unexpected API endpoint; refusing operation.")
    for node in owned:
        if node["Config"]["Labels"].get("io.x-k8s.kind.cluster") != CLUSTER:
            raise RuntimeError("Unexpected kind node ownership.")


def kube(*args, **kwargs):
    # Explicit context and kubeconfig on every request, including mutations.
    verify_context()
    return run(tool("kubectl"), "--kubeconfig", KUBECONFIG, "--context", CONTEXT, *args, **kwargs)


def free_ports():
    for port in PORTS:
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError as exc:
                raise RuntimeError(f"Required localhost port {port} is occupied; no resources changed.") from exc


def doctor():
    print(f"Repository: {ROOT}; writable: {os.access(ROOT, os.W_OK)}", flush=True)
    print(f"CPU threads: {os.cpu_count()}; /lab free: {shutil.disk_usage(ROOT).free // 2**30} GiB", flush=True)
    print(Path("/proc/meminfo").read_text().splitlines()[:3], flush=True)
    for args in (("docker", "version"), ("docker", "compose", "version"),
                 (tool("kind"), "version"), (tool("kubectl"), "version", "--client"),
                 ("git", "--version"), ("python3", "--version")):
        run(*args)
    info = docker_json("info", "--format", "{{json .}}")
    if info["CgroupVersion"] != "2":
        raise RuntimeError("Pinned Kubernetes 1.35 requires cgroup v2.")
    if os.cpu_count() < 4 or shutil.disk_usage(ROOT).free < 8 * 2**30:
        raise RuntimeError("Need at least 4 logical CPUs and 8 GiB free storage.")
    available = int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemAvailable:")))
    if available < 4 * 1024**2:
        raise RuntimeError("Need at least 4 GiB available memory for the two-node lab.")
    run("docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}")
    run("ss", "-ltn")
    if not owned_nodes():
        if not exists("container", REGISTRY):
            free_ports()
    else:
        verify_context()
    print("Doctor: PASS", flush=True)


def up():
    doctor()
    STATE.mkdir(exist_ok=True, mode=0o700)
    os.chmod(STATE, 0o700)
    current = owned_nodes()
    if exists("container", REGISTRY):
        labeled("container", REGISTRY)
    if exists("network", NETWORK):
        labeled("network", NETWORK)
    if not current:
        # Check all ports before creating resources. Registry may survive partial setup.
        for port in PORTS:
            if port == 15000 and exists("container", REGISTRY):
                continue
            with socket.socket() as sock:
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError as exc:
                    raise RuntimeError(f"Port {port} is occupied; refusing setup.") from exc
    if not exists("network", NETWORK):
        run("docker", "network", "create", "--label", f"{LABEL}={ROOT}", NETWORK)
    for directory in ("audit", "registry"):
        (ROOT / "evidence" / directory).mkdir(exist_ok=True)
    if not exists("container", REGISTRY):
        run("docker", "run", "-d", "--name", REGISTRY, "--restart=unless-stopped",
            "--label", f"{LABEL}={ROOT}", "--network", NETWORK,
            "-p", "127.0.0.1:15000:5000", "-v", f"{ROOT}/evidence/registry:/var/lib/registry",
            versions()["registry_image"])
    elif not labeled("container", REGISTRY)["State"]["Running"]:
        run("docker", "start", REGISTRY)
    if not current:
        config = (ROOT / "infra/kind/cluster.yaml.tmpl").read_text().replace("${ROOT}", str(ROOT))
        (STATE / "kind.yaml").write_text(config)
        env = dict(os.environ, KIND_EXPERIMENTAL_DOCKER_NETWORK=NETWORK)
        try:
            run(tool("kind"), "create", "cluster", "--name", CLUSTER, "--config", STATE / "kind.yaml",
                "--kubeconfig", KUBECONFIG, "--image", versions()["node_image"], "--wait", "300s", env=env)
        finally:
            created = nodes()
            (STATE / "owner.json").write_text(json.dumps({"root": str(ROOT), "node_ids": [n["Id"] for n in created]}))
    verify_context()
    os.chmod(KUBECONFIG, 0o600)
    for node in owned_nodes():
        directory = "/etc/containerd/certs.d/localhost:15000"
        run("docker", "exec", node["Id"], "mkdir", "-p", directory)
        run("docker", "exec", "-i", node["Id"], "cp", "/dev/stdin", f"{directory}/hosts.toml",
            data=f'[host."http://{REGISTRY}:5000"]\n  capabilities = ["pull", "resolve"]\n')
    kube("apply", "-f", ROOT / "infra/registry/hosting.yaml")
    kube("wait", "--for=condition=Ready", "nodes", "--all", "--timeout=300s")
    print("Lab ready. Next: make build deploy", flush=True)


def build():
    labeled("container", REGISTRY)
    STATE.mkdir(exist_ok=True)
    run("docker", "build", "--label", f"{LABEL}={ROOT}", "-t", IMAGE, ".")
    run("docker", "push", IMAGE)
    digests = docker_json("image", "inspect", IMAGE)[0]["RepoDigests"]
    digest = next(d for d in digests if d.startswith("localhost:15000/enterprise-records@sha256:"))
    (STATE / "image.txt").write_text(digest + "\n")
    print(f"Deployment image: {digest}", flush=True)


def deploy():
    verify_context()
    if not (STATE / "image.txt").exists():
        raise RuntimeError("Missing built image digest. Run make build first.")
    image = (STATE / "image.txt").read_text().strip()
    if not image.startswith("localhost:15000/enterprise-records@sha256:"):
        raise RuntimeError("Image must come from the project-local registry.")
    for env in ENVIRONMENTS:
        rendered = run(tool("kubectl"), "kustomize", ROOT / "infra/kubernetes/overlays" / env, capture=True)
        kube("apply", "-f", "-", data=rendered.replace(IMAGE, image))
        kube("-n", env, "rollout", "status", "deployment/enterprise-records", "--timeout=300s")


def status():
    kube("get", "nodes", "-o", "wide")
    for env in ENVIRONMENTS:
        kube("-n", env, "get", "deploy,pods,svc,sa,roles,rolebindings,configmaps,secrets")
    run("docker", "ps", "--filter", f"label={LABEL}={ROOT}", "--format", "{{.Names}}\t{{.Ports}}")


def logs():
    for env in ENVIRONMENTS:
        print(f"--- {env} ---", flush=True)
        kube("-n", env, "logs", "deployment/enterprise-records", "--tail=30")


def audit_events():
    # API-server files are root-owned (0600). Read through the owned node's
    # Docker API and save a user-owned export, also retained after teardown.
    directory = ROOT / "evidence/audit"
    directory.mkdir(exist_ok=True)
    export = directory / "export.jsonl"
    control_planes = [n for n in owned_nodes() if n["Name"] == f"/{CLUSTER}-control-plane"]
    if control_planes:
        payload = run("docker", "exec", control_planes[0]["Id"], "sh", "-c",
                      "cat /var/log/kubernetes/audit/*.log", capture=True)
        export.write_text(payload + "\n")
    events = []
    if export.exists():
        for line in export.read_text().splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a concurrent write may leave an incomplete last line
    return events


def audit():
    events = audit_events()
    if not events:
        raise RuntimeError("No API audit records found. Run make up deploy integration.")
    relevant = [e for e in events if e.get("objectRef", {}).get("namespace") in ENVIRONMENTS]
    for event in relevant[-20:]:
        print(json.dumps({"auditID": event["auditID"], "user": event["user"]["username"],
                          "verb": event["verb"], "object": event.get("objectRef"),
                          "status": event.get("responseStatus", {}).get("code"),
                          "authorization": event.get("annotations", {})}))
    print(f"Read {len(events)} real API audit events; {len(relevant)} in lab namespaces.")


def test():
    run("docker", "build", "--target", "test", "--label", f"{LABEL}={ROOT}",
        "-t", "cloud-native-lab-tests:0.1.0", ".")
    run("docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
        "--label", f"{LABEL}={ROOT}", "cloud-native-lab-tests:0.1.0")


def integration():
    verify_context()
    ready = json.loads(kube("get", "nodes", "-o", "json", capture=True))["items"]
    assert len(ready) == 2 and all(any(c["type"] == "Ready" and c["status"] == "True"
                                        for c in n["status"]["conditions"]) for n in ready)
    print("PASS: both nodes Ready", flush=True)
    for env, port in zip(ENVIRONMENTS, (18080, 18081)):
        for endpoint in ("health", "version", "records"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/{endpoint}", timeout=10) as response:
                data = json.load(response)
                assert data["environment"] == env
                if endpoint == "health":
                    assert data["status"] == "ok"
        pods = json.loads(kube("-n", env, "get", "pods", "-l", "app=enterprise-records", "-o", "json", capture=True))["items"]
        assert len(pods) == 1
        pod = pods[0]
        assert pod["spec"]["automountServiceAccountToken"] is False
        assert pod["spec"]["containers"][0]["image"] == (STATE / "image.txt").read_text().strip()
        assert pod["status"]["containerStatuses"][0]["ready"]
        kube("-n", env, "exec", "deployment/enterprise-records", "--", "python", "-c",
             "import os; assert os.getuid() == 10001; "
             "assert os.statvfs('/').f_flag & os.ST_RDONLY; "
             "assert not os.path.exists('/var/run/secrets/kubernetes.io/serviceaccount/token')")
        identity = f"system:serviceaccount:{env}:enterprise-records"
        assert kube("auth", "can-i", "get", "configmap/enterprise-config", "-n", env,
                    f"--as={identity}", capture=True) == "yes"
        denial = run(tool("kubectl"), "--kubeconfig", KUBECONFIG, "--context", CONTEXT,
                     "auth", "can-i", "get", "secrets", "-n", env, f"--as={identity}", capture=True, check=False)
        assert denial == "no"
        other = "production" if env == "development" else "development"
        assert kube("auth", "can-i", "get", "configmap/enterprise-config", "-n", other,
                    f"--as={identity}", capture=True, check=False) == "no"
        print(f"PASS: {env} HTTP, digest pull, readiness, non-root/read-only runtime, no token and RBAC isolation", flush=True)
    with urllib.request.urlopen("http://127.0.0.1:15000/v2/enterprise-records/tags/list", timeout=10) as response:
        assert "0.1.0" in json.load(response)["tags"]
    print("PASS: local registry tag available; pods pulled the pushed digest", flush=True)
    # Prove a real API mutation is recorded, correlated by unique resource name.
    marker = f"audit-check-{time.time_ns()}"
    kube("-n", "development", "create", "configmap", marker, "--from-literal=purpose=live-audit-verification")
    kube("-n", "development", "delete", "configmap", marker)
    # Prove sensitive-resource reads are metadata-only, plus an actual 403 event.
    kube("-n", "development", "get", "secret", "synthetic-integration-fixture", "-o", "name")
    kube("-n", "development", "get", "secret", "synthetic-integration-fixture",
         "--as=system:serviceaccount:development:enterprise-records", check=False, capture=True)
    matched = []
    for _ in range(30):
        events = audit_events()
        matched = [e for e in events if e.get("objectRef", {}).get("name") == marker
                   and e.get("stage") == "ResponseComplete"]
        sensitive = [e for e in events if e.get("objectRef", {}).get("resource") == "secrets"
                     and e.get("objectRef", {}).get("name") == "synthetic-integration-fixture"
                     and e.get("stage") == "ResponseComplete"]
        if {"create", "delete"} <= {e["verb"] for e in matched} and any(e.get("responseStatus", {}).get("code") == 403 for e in sensitive):
            break
        time.sleep(1)
    assert {"create", "delete"} <= {e["verb"] for e in matched}, "Real mutation not found in audit log"
    assert all(e["level"] == "Metadata" and "requestObject" not in e and "responseObject" not in e for e in events)
    assert any(e.get("responseStatus", {}).get("code") == 403 for e in sensitive)
    evidence = ROOT / "evidence/task-01"
    evidence.mkdir(exist_ok=True)
    (evidence / "live-audit-events.json").write_text(json.dumps(matched + sensitive, indent=2) + "\n")
    print(f"PASS: live audit create/delete {marker}; secret metadata and denied request verified", flush=True)


def down():
    current = owned_nodes()
    # Check all ownership before any deletion.
    for kind, name in (("container", REGISTRY), ("network", NETWORK)):
        if exists(kind, name):
            labeled(kind, name)
    if current:
        verify_context()
        print(f"Verified destructive target: {CONTEXT}, {KUBECONFIG}", flush=True)
        audit_events()
        env = dict(os.environ, KIND_EXPERIMENTAL_DOCKER_NETWORK=NETWORK)
        run(tool("kind"), "delete", "cluster", "--name", CLUSTER, "--kubeconfig", KUBECONFIG, env=env)
    if exists("container", REGISTRY):
        run("docker", "rm", "-f", REGISTRY)
    if exists("network", NETWORK):
        network = labeled("network", NETWORK)
        if network.get("Containers"):
            raise RuntimeError("Owned network still has endpoints; leaving it intact.")
        run("docker", "network", "rm", NETWORK)
    KUBECONFIG.unlink(missing_ok=True)
    (STATE / "owner.json").unlink(missing_ok=True)
    print("Lab removed; audit evidence, registry data, tools and images retained.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("doctor", "up", "build", "deploy", "status", "logs", "audit", "test", "integration", "down"))
    args = parser.parse_args()
    try:
        globals()[args.command]()
    except (RuntimeError, OSError, AssertionError, KeyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
