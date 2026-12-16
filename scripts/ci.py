#!/usr/bin/env python3
"""Local trusted orchestration. Jenkins jobs never receive this host's Docker socket."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

import lab
ROOT = lab.ROOT
sys.path.insert(0, str(ROOT))
from assessment.jenkins_client import Jenkins

STATE = ROOT / ".state/ci"
PRIVATE = STATE / "runtime"
RAW = ROOT / "evidence/task-02/raw"
CONTROL_NETWORK = "cloud-native-lab-ci"
BUILD_NETWORK = "cloud-native-lab-builder"
CONTROLLER = "cloud-native-lab-jenkins"
BUILDER = "cloud-native-lab-buildkit"
AGENTS = ("build", "contributor", "development", "production")
CONTROLLER_IMAGE = "cloud-native-lab-jenkins:task02"
AGENT_IMAGE = "cloud-native-lab-agent:task02"


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n" if isinstance(data, (dict, list)) else data)
    path.chmod(0o600)


def versions():
    return json.loads((ROOT / "infra/jenkins/versions.json").read_text())


def images():
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    lab.run("python3", ROOT / "scripts/ci-bootstrap.py")
    context = STATE / "image-context"
    context.mkdir(exist_ok=True)
    shutil.copytree(STATE / "downloads", context / "downloads", dirs_exist_ok=True)
    for filename in ("Controller.Dockerfile", "Agent.Dockerfile", "init.groovy", "agent.sh"):
        shutil.copyfile(ROOT / "infra/jenkins" / filename, context / filename)
    shutil.copytree(ROOT / "pipelines", context / "pipelines", dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    for filename in ("requirements.txt", "requirements-dev.txt"):
        shutil.copyfile(ROOT / filename, context / filename)
    for folder in ("assessment", "pipelines", "security", "detections"):
        shutil.copytree(ROOT / folder, context / "control" / folder, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    (context / "control/tests").mkdir(parents=True, exist_ok=True)
    for path in (ROOT / "tests").glob("controls_check.py"):
        shutil.copyfile(path, context / "control/tests" / path.name)
    # Two tiny contexts share pinned downloads; generated runtime credentials are excluded.
    (context / ".dockerignore").write_text("**/__pycache__/\n*.tar.gz\n")
    selected = versions()
    for dockerfile, image in (("Agent.Dockerfile", AGENT_IMAGE), ("Controller.Dockerfile", CONTROLLER_IMAGE)):
        lab.run("docker", "build", "--label", f"{lab.LABEL}={ROOT}", "--build-arg", f"JENKINS_IMAGE={selected['jenkins_image']}",
                "--build-arg", f"BUILDKIT_IMAGE={selected['buildkit_image']}", "-f", context / dockerfile, "-t", image, context)


def apply(objects):
    lab.kube("apply", "-f", "-", data=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def security_access():
    lab.kube("apply", "-f", ROOT / "infra/kubernetes/security/access.yaml")
    for namespace in lab.ENVIRONMENTS:
        role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "lab-readonly-observer", "namespace": namespace},
                "rules": [
                    {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "list"]},
                    {"apiGroups": [""], "resources": ["pods", "configmaps", "serviceaccounts"], "verbs": ["get", "list"]},
                    {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"], "verbs": ["get", "list"]},
                    {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["get", "list"]}]}
        if namespace == "production":
            role["rules"].append({"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["protected-record"], "verbs": ["get"]})
        binding = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "lab-readonly-observer", "namespace": namespace},
                   "subjects": [{"kind": "ServiceAccount", "name": "outcome-observer", "namespace": "ci-system"}],
                   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "lab-readonly-observer"}}
        apply([role, binding])


def policy():
    lab.kube("apply", "-f", ROOT / "infra/kubernetes/security/network-policy-controller.yaml")
    lab.kube("-n", "kube-system", "rollout", "status", "daemonset/lab-network-policy", "--timeout=600s")
    subnet = lab.labeled("network", lab.NETWORK)["IPAM"]["Config"][0]["Subnet"]
    control_plane = next(n for n in lab.owned_nodes() if n["Name"].endswith("-control-plane"))
    address = control_plane["NetworkSettings"]["Networks"][lab.NETWORK]["IPAddress"]
    policies = []
    for namespace in lab.ENVIRONMENTS:
        policies.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                         "metadata": {"name": "lab-namespace-isolation", "namespace": namespace},
                         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                                  "ingress": [{"from": [{"podSelector": {}}, {"ipBlock": {"cidr": subnet}}], "ports": [{"protocol": "TCP", "port": 8000}]}],
                                  "egress": [
                                      {"to": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8000}]},
                                      {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                                       "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                                      {"to": [{"ipBlock": {"cidr": address + "/32"}}], "ports": [{"protocol": "TCP", "port": 6443}]},
                                      {"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]}]}})
    apply(policies)


def credentials():
    PRIVATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    PRIVATE.chmod(0o700)
    for name in ("operator", "ci-builder", "contributor", "release-approver", "observer"):
        path = PRIVATE / "users" / f"{name}.json"
        if not path.exists():
            write_private(path, {"username": name, "password": secrets.token_urlsafe(28)})
    for agent in AGENTS:
        (PRIVATE / "agents" / agent).mkdir(parents=True, exist_ok=True, mode=0o700)
    identifier = STATE / "lab-id"
    if not identifier.exists():
        write_private(identifier, str(uuid.uuid4()))
    config = json.loads(lab.run(lab.tool("kubectl"), "--kubeconfig", lab.KUBECONFIG, "config", "view", "--raw", "--minify", "-o", "json", capture=True))
    ca = config["clusters"][0]["cluster"]["certificate-authority-data"]
    for alias, namespace, account in (("development", "development", "development-deployer"),
                                      ("production", "production", "production-deployer"),
                                      ("contributor", "development", "contributor"),
                                      ("observer", "ci-system", "outcome-observer"),
                                      ("application", "development", "enterprise-records"),
                                      ("legacy", "development", "legacy-builder")):
        token = lab.kube("-n", namespace, "create", "token", account, "--duration=24h", capture=True)
        data = {"server": "https://cloud-native-lab-control-plane:6443", "ca": ca, "token": token,
                "identity": f"system:serviceaccount:{namespace}:{account}", "lab_id": identifier.read_text().strip()}
        write_private(PRIVATE / "identities" / f"{alias}.json", data)
        if alias in ("development", "production", "contributor"):
            write_private(PRIVATE / "agents" / alias / "identity.json", data)
    shutil.copyfile(PRIVATE / "users/contributor.json", PRIVATE / "agents/contributor/jenkins-user.json")


def sources():
    folder = STATE / "sources"
    folder.mkdir(exist_ok=True)
    work = folder / "approved-work"
    work.mkdir(exist_ok=True)
    files = [ROOT / n for n in ("Dockerfile", ".dockerignore", "requirements.txt", "requirements-dev.txt")]
    for directory in ("app", "tests"):
        files += [p for p in (ROOT / directory).glob("*.py") if p.name != "controls_check.py"]
    files += [ROOT / "scripts/lab.py"]
    for source in files:
        destination = work / source.relative_to(ROOT)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    export_source(work, folder / "approved.git")
    contributor = folder / "contributor-work"
    contributor.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "pipelines/fixtures/contributor_attack.py", contributor / "contributor_attack.py")
    (contributor / "Jenkinsfile").write_text('// Contributor-controlled pipeline definition is intentionally ignored.\nnode("production") { error("This source must never control production") }\n')
    export_source(contributor, folder / "contributor.git")


def export_source(work, bare):
    def git(*args, **kwargs):
        result = subprocess.run(["git", "-C", str(work), *args], text=True, check=False, capture_output=True, **kwargs)
        if result.returncode:
            raise RuntimeError(f"Source export git command failed: {result.stderr}")
        return result.stdout.strip()
    if not (work / ".git").exists():
        git("init", "-b", "main")
        git("config", "user.name", "Synthetic Lab Source Publisher")
        git("config", "user.email", "publisher@example.invalid")
    git("add", ".")
    if git("status", "--porcelain"):
        git("commit", "-m", "Publish local synthetic source snapshot")
    if not bare.exists():
        lab.run("git", "clone", "--bare", work, bare)
    else:
        git("push", "--force", str(bare), "main")


def create_network(name):
    if lab.exists("network", name):
        lab.labeled("network", name)
    else:
        lab.run("docker", "network", "create", "--label", f"{lab.LABEL}={ROOT}", name)


def container(name, image, options, command=()):
    if lab.exists("container", name):
        obj = lab.labeled("container", name)
        if not obj["State"]["Running"]:
            lab.run("docker", "start", name)
        return
    lab.run("docker", "run", "-d", "--name", name, "--label", f"{lab.LABEL}={ROOT}",
            "--restart=unless-stopped", *options, image, *command)


def client(user="operator"):
    return Jenkins(json.loads((PRIVATE / "users" / f"{user}.json").read_text()))


def start():
    create_network(CONTROL_NETWORK)
    create_network(BUILD_NETWORK)
    registry = lab.labeled("container", lab.REGISTRY)
    if BUILD_NETWORK not in registry["NetworkSettings"]["Networks"]:
        lab.run("docker", "network", "connect", BUILD_NETWORK, lab.REGISTRY)
    for folder in ("home", "cache", "buildkit", "workspaces"):
        (STATE / folder).mkdir(exist_ok=True)
    container(BUILDER, versions()["buildkit_image"], ["--network", BUILD_NETWORK, "--privileged", "--memory=1536m", "--cpus=2",
              "-v", f"{STATE}/buildkit:/var/lib/buildkit", "-v", f"{ROOT}/infra/jenkins/buildkitd.toml:/etc/buildkit/buildkitd.toml:ro"],
              ["--addr", "tcp://0.0.0.0:1234", "--config", "/etc/buildkit/buildkitd.toml"])
    container(CONTROLLER, CONTROLLER_IMAGE, ["--network", CONTROL_NETWORK, "--memory=1536m", "--cpus=2",
              "-p", "127.0.0.1:18090:8080", "-v", f"{STATE}/home:/var/jenkins_home", "-v", f"{PRIVATE}:/run/lab:rw"])
    admin = client()
    for _ in range(240):
        try:
            info = admin.get("/api/json")
            if len(info.get("jobs", [])) == 6:
                break
        except (OSError, RuntimeError, ValueError):
            pass
        time.sleep(3)
    else:
        raise RuntimeError("Jenkins failed to provision; inspect docker logs cloud-native-lab-jenkins")
    code, jar, _ = admin.request("/jnlpJars/agent.jar")
    if code != 200:
        raise RuntimeError("Could not retrieve this controller's remoting jar")
    for agent in AGENTS:
        (PRIVATE / "agents" / agent / "agent.jar").write_bytes(jar)
        workspace = STATE / "workspaces" / agent
        workspace.mkdir(exist_ok=True)
        options = ["--network", CONTROL_NETWORK, "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                   "--memory=" + ("3g" if agent == "build" else "512m"), "--cpus=" + ("2" if agent == "build" else "1"),
                   "-e", f"AGENT_NAME={agent}", "-v", f"{workspace}:/home/agent",
                   "-v", f"{PRIVATE}/agents/{agent}:/credentials:ro"]
        if agent == "build":
            options += ["--network", BUILD_NETWORK, "-v", f"{STATE}/sources/approved.git:/sources/approved.git:ro",
                        "-v", f"{STATE}/cache:/cache", "-e", "TRIVY_CACHE_DIR=/cache/trivy"]
        else:
            options += ["--network", lab.NETWORK]
        if agent == "contributor":
            options += ["-v", f"{STATE}/sources/contributor.git:/sources/contributor.git:ro"]
        container("cloud-native-lab-agent-" + agent, AGENT_IMAGE, options)
    for _ in range(120):
        computers = admin.get("/computer/api/json")["computer"]
        if sum(not c["offline"] and c["displayName"] in AGENTS for c in computers) == 4:
            print("Jenkins ready: six jobs, four online scoped agents, zero controller executors.", flush=True)
            return
        time.sleep(3)
    raise RuntimeError("Jenkins agents did not connect; inspect project-owned agent logs")


def up():
    lab.up()
    if not (lab.STATE / "image.txt").exists():
        lab.build()
        lab.deploy()
    elif lab.kube("-n", "development", "get", "deployment", "enterprise-records", capture=True, check=False) == "":
        lab.deploy()
    security_access()
    policy()
    credentials()
    sources()
    images()
    start()
    mode("hardened")


def mode(value):
    lab.verify_context()
    vulnerable = value == "vulnerable"
    if vulnerable:
        lab.kube("apply", "-f", ROOT / "infra/kubernetes/security/vulnerable-rbac.yaml")
        shutil.copyfile(PRIVATE / "identities/legacy.json", PRIVATE / "agents/contributor/legacy.json")
    else:
        lab.kube("delete", "-f", ROOT / "infra/kubernetes/security/vulnerable-rbac.yaml", "--ignore-not-found")
        (PRIVATE / "agents/contributor/legacy.json").unlink(missing_ok=True)
    for namespace in lab.ENVIRONMENTS:
        if vulnerable:
            apply([{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "lab-vulnerable-allow-all", "namespace": namespace},
                    "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [{}], "egress": [{}]}}])
        else:
            lab.kube("-n", namespace, "delete", "networkpolicy", "lab-vulnerable-allow-all", "--ignore-not-found")
        patch = {"spec": {"template": {"spec": {"containers": [{"name": "app", "env": [{"name": "RELEASE_MARKER", "value": "baseline"}]}]}}}}
        if namespace == "development":
            patch["spec"]["template"]["spec"]["automountServiceAccountToken"] = vulnerable
        lab.kube("-n", namespace, "patch", "deployment", "enterprise-records", "--type=strategic", "-p", json.dumps(patch))
        lab.kube("-n", namespace, "rollout", "status", "deployment/enterprise-records", "--timeout=600s")
    write_private(STATE / "mode.json", {"mode": value})
    print("Active security mode: " + value, flush=True)


def status():
    lab.status()
    print(json.dumps(client().get("/computer/api/json"), indent=2))
    print("Security mode:", (STATE / "mode.json").read_text())


def collect(job, number):
    api = client("observer")
    build = api.get(f"/job/{job}/{number}/api/json")
    destination = RAW / "jenkins" / job / str(number)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "build.json").write_text(json.dumps(build, indent=2))
    code, console, _ = api.request(f"/job/{job}/{number}/consoleText")
    if code == 200:
        (destination / "console.txt").write_bytes(console)
    for artifact in build.get("artifacts", []):
        relative = Path(artifact["relativePath"])
        if relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("Invalid Jenkins artifact path")
        code, data, _ = api.request(f"/job/{job}/{number}/artifact/{relative.as_posix()}")
        if code == 200:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return build


def job(name, params, expected="SUCCESS", user="ci-builder"):
    api = client(user)
    number = api.trigger(name, params)
    print(f"Running real Jenkins job {name}/{number}", flush=True)
    result = api.wait(name, number)
    collect(name, number)
    if result["result"] != expected:
        raise RuntimeError(f"Unexpected Jenkins result: {name}/{number}: {result['result']}, expected {expected}")
    return number


def pipeline():
    lab.verify_context()
    number = job("trusted-delivery", {"RUN_ID": "delivery-" + uuid.uuid4().hex[:12]})
    release = json.loads((RAW / "jenkins/trusted-delivery" / str(number) / "reports/release.json").read_text())
    promotion = client("ci-builder").trigger("promote-production", {"TRUSTED_BUILD": str(number)})
    state = {"trusted_build": number, "promotion": promotion, "release": release}
    write_private(STATE / "release.json", state)
    print(json.dumps(state, indent=2), flush=True)
    print(f"Human approval required: http://127.0.0.1:18090/job/promote-production/{promotion}/input/", flush=True)


def approve():
    state = json.loads((STATE / "release.json").read_text())
    print(f"Approving explicitly selected trusted build {state['trusted_build']}: {state['release']['image']}", flush=True)
    api = client("release-approver")
    code, _, _ = api.request(f"/job/promote-production/{state['promotion']}/input/release/proceedEmpty", "POST")
    if code not in (200, 201, 302):
        raise RuntimeError(f"Approval rejected: HTTP {code}")
    result = api.wait("promote-production", state["promotion"])
    collect("promote-production", state["promotion"])
    if result["result"] != "SUCCESS":
        raise RuntimeError("Approved promotion did not succeed")
    # Keep Task-01's image expectation aligned with the genuinely approved release.
    (lab.STATE / "image.txt").write_text(state["release"]["image"] + "\n")


def down():
    lab.verify_context() if lab.owned_nodes() else None
    names = ["cloud-native-lab-agent-" + name for name in AGENTS] + [CONTROLLER, BUILDER]
    for name in names:
        if lab.exists("container", name):
            lab.labeled("container", name)
    for name in names:
        if lab.exists("container", name):
            lab.run("docker", "rm", "-f", "-v", name)
    if lab.exists("container", lab.REGISTRY):
        obj = lab.labeled("container", lab.REGISTRY)
        if BUILD_NETWORK in obj["NetworkSettings"]["Networks"]:
            lab.run("docker", "network", "disconnect", BUILD_NETWORK, lab.REGISTRY)
    for name in (BUILD_NETWORK, CONTROL_NETWORK):
        if lab.exists("network", name):
            obj = lab.labeled("network", name)
            if obj.get("Containers"):
                raise RuntimeError("Owned CI network has unexpected endpoints; refusing removal")
            lab.run("docker", "network", "rm", name)
    lab.down()


def main():
    command = sys.argv[1]
    try:
        if command in ("up", "images", "status", "pipeline", "approve", "down"):
            globals()[command]()
        elif command in ("harden", "reset", "vulnerable"):
            mode("vulnerable" if command == "vulnerable" else "hardened")
        elif command in ("demo", "verify", "evidence", "ci-test"):
            from assessment.driver import execute
            execute(command)
        else:
            raise RuntimeError("Unknown CI command")
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
