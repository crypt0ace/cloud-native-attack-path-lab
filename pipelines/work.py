"""Trusted stage implementation, installed outside application-controlled checkout."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

sys.path.insert(0, "/opt/control")
from assessment.kube import Kube

REPORTS = Path("reports")
REGISTRY = "http://cloud-native-lab-registry:5000"
REPOSITORY = "enterprise-records"
ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json"))


def event(kind, **fields):
    data = {"event": kind, "job": os.getenv("JOB_NAME", "local"), "build": os.getenv("BUILD_NUMBER", "0"),
            "run_id": os.getenv("RUN_ID", "manual"), **fields}
    print("CNLAB_EVENT " + json.dumps(data), flush=True)
    return data


def save(name, value):
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / name).write_text(json.dumps(value, indent=2) + "\n")


def command(args, check=True, **kwargs):
    result = subprocess.run(args, check=False, **kwargs)
    if check and result.returncode:
        event("security_gate_failed", stage=sys.argv[1], exit_code=result.returncode)
        raise RuntimeError(f"Stage command failed: {args[0]} ({result.returncode})")
    return result


def scan_gate(path):
    report = json.loads(Path(path).read_text())
    failures = [v for target in report.get("Results", []) for v in target.get("Vulnerabilities", [])
                if v.get("Severity") == "CRITICAL" and v.get("FixedVersion")]
    event("vulnerability_gate", critical_fixable=len(failures), report=str(path))
    if failures:
        raise RuntimeError("Fixable CRITICAL vulnerabilities block delivery; inspect retained Trivy report")


def trivy(kind, output, *extra):
    command(["trivy", kind, "--scanners", "vuln", "--format", "json", "--output", str(REPORTS / output), *extra])
    scan_gate(REPORTS / output)


def integrity(mismatch=False):
    release = json.loads((REPORTS / "release.json").read_text())
    expected = release["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected) or release["job"] != "trusted-delivery":
        raise ValueError("Invalid trusted artifact metadata")
    candidate = "sha256:" + "0" * 64 if mismatch else expected
    if candidate != expected:
        result = event("artifact_integrity_failed", expected=expected, observed=candidate, synthetic_fixture=True)
        save("integrity.json", result)
        raise RuntimeError("Unexpected artifact digest rejected before any deployment API call")
    request = urllib.request.Request(f"{REGISTRY}/v2/{REPOSITORY}/manifests/{expected}", headers={"Accept": ACCEPT})
    with urllib.request.urlopen(request, timeout=30) as response:
        body = response.read()
        actual = "sha256:" + hashlib.sha256(body).hexdigest()
        header = response.headers.get("Docker-Content-Digest")
    if actual != expected or header != expected:
        save("integrity.json", event("artifact_integrity_failed", expected=expected, observed=actual))
        raise RuntimeError("Published manifest bytes do not match trusted metadata")
    save("integrity.json", event("artifact_integrity_verified", expected=expected, observed=actual))
    return release


def run(stage, args):
    REPORTS.mkdir(exist_ok=True)
    run_id = os.getenv("RUN_ID", "manual")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", run_id):
        raise ValueError("Invalid correlation identifier")
    if stage == "unit":
        env = dict(os.environ, PYTHONPATH=str(Path.cwd()))
        command(["/opt/app-tests/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml=reports/unit.xml", "tests"], env=env)
        visible = sorted(p.name for p in Path("/credentials").iterdir())
        if "identity.json" in visible or "production.json" in visible or Path("/var/run/docker.sock").exists():
            raise RuntimeError("Build credential or socket isolation failed")
        save("build-isolation.json", event("build_isolation_verified", credential_filenames=visible, host_docker_socket=False))
    elif stage == "semgrep":
        command(["/opt/scanners/bin/semgrep", "scan", "--config", "/opt/control/security/semgrep.yaml", "--metrics", "off",
                 "--error", "--json", "--output", "reports/semgrep.json", "app"],
                env=dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off"))
    elif stage == "gitleaks":
        command(["gitleaks", "dir", ".", "--config", "/opt/control/security/gitleaks.toml", "--redact",
                 "--report-format", "json", "--report-path", "reports/gitleaks.json"])
    elif stage == "dependencies":
        trivy("fs", "dependencies.json", "--pkg-types", "library", "--skip-dirs", "reports", ".")
    elif stage == "build":
        command(["buildctl", "--addr", "tcp://cloud-native-lab-buildkit:1234", "build", "--frontend", "dockerfile.v0",
                 "--local", "context=.", "--local", "dockerfile=.", "--opt", "platform=linux/amd64",
                 "--output", f"type=oci,dest={Path.cwd()}/artifact.oci.tar", "--metadata-file", "reports/buildkit.json"])
    elif stage == "image-scan":
        trivy("image", "image-vulnerabilities.json", "--input", "artifact.oci.tar")
    elif stage == "sbom":
        command(["trivy", "image", "--input", "artifact.oci.tar", "--format", "cyclonedx", "--output", "reports/sbom.cdx.json"])
        sbom = json.loads((REPORTS / "sbom.cdx.json").read_text())
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise RuntimeError("SBOM is missing components")
    elif stage == "publish":
        number = os.environ["BUILD_NUMBER"]
        command(["skopeo", "copy", "--preserve-digests", "--dest-tls-verify=false", "oci-archive:artifact.oci.tar",
                 f"docker://cloud-native-lab-registry:5000/{REPOSITORY}:ci-{number}"])
        with tarfile.open("artifact.oci.tar") as archive:
            index = json.load(archive.extractfile("index.json"))
        digest = index["manifests"][0]["digest"]
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        release = {"job": "trusted-delivery", "build": int(number), "commit": commit, "digest": digest,
                   "image": f"localhost:15000/{REPOSITORY}@{digest}", "gates_passed": True,
                   "sbom_sha256": hashlib.sha256((REPORTS / "sbom.cdx.json").read_bytes()).hexdigest()}
        save("release.json", release)
        integrity()
        event("artifact_published", **release)
    elif stage == "deploy":
        namespace = args[0]
        release = integrity()
        client = Kube("/credentials/identity.json", f"{run_id}/delivery-{namespace}/jenkins-{os.environ['JOB_NAME']}-{os.environ['BUILD_NUMBER']}")
        expected_identity = f"system:serviceaccount:{namespace}:{namespace}-deployer"
        if client.config["identity"] != expected_identity:
            raise RuntimeError("Deployment agent credential scope mismatch")
        marker = f"approved-{release['build']}" if namespace == "production" else f"candidate-{release['build']}"
        code, _ = client.deploy(namespace, release["image"], marker)
        save("deployment.json", event("deployment_activity", identity=expected_identity, namespace=namespace, status=code, image=release["image"]))
        if code != 200:
            raise RuntimeError(f"Deployment authorization denied: HTTP {code}")
        client.wait(namespace)
    elif stage == "integration":
        namespace = args[0]
        release = json.loads((REPORTS / "release.json").read_text())
        client = Kube("/credentials/identity.json", f"{run_id}/verify-{namespace}")
        deployment = client.wait(namespace)
        assert deployment["spec"]["template"]["spec"]["containers"][0]["image"] == release["image"]
        port = 30080 if namespace == "development" else 30081
        results = {}
        for endpoint in ("health", "version", "records"):
            with urllib.request.urlopen(f"http://cloud-native-lab-worker:{port}/{endpoint}", timeout=15) as response:
                data = json.load(response)
            assert data["environment"] == namespace
            if endpoint == "health": assert data["status"] == "ok"
            results[endpoint] = data
        save("integration.json", event("deployment_verified", namespace=namespace, image=release["image"], responses=results))
    elif stage == "integrity":
        integrity("--mismatch-canary" in args)
    elif stage == "dev-denial":
        client = Kube("/credentials/identity.json", f"{run_id}/development-boundary/jenkins-{os.environ['BUILD_NUMBER']}")
        code, _ = client.deploy("production", marker="blocked-development-" + run_id)
        save("result.json", event("unauthorized_production_attempt", identity=client.config["identity"], status=code))
        if code != 403: raise RuntimeError("Development identity unexpectedly modified production")
    elif stage == "scanner-canary":
        Path("fixture").mkdir(exist_ok=True)
        shutil.copyfile("/opt/control/pipelines/fixtures/scanner_violation.py", "fixture/canary.py")
        semgrep = command(["/opt/scanners/bin/semgrep", "scan", "--config", "/opt/control/security/semgrep.yaml", "--metrics", "off", "--error",
                           "--json", "--output", "reports/semgrep-canary.json", "fixture"], check=False,
                          env=dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0"))
        gitleaks = command(["gitleaks", "dir", "fixture", "--config", "/opt/control/security/gitleaks.toml", "--redact",
                           "--report-format", "json", "--report-path", "reports/gitleaks-canary.json"], check=False)
        semgrep_findings = len(json.loads((REPORTS / "semgrep-canary.json").read_text()).get("results", []))
        gitleaks_findings = len(json.loads((REPORTS / "gitleaks-canary.json").read_text()))
        result = event("security_gate_failed", synthetic_fixture=True, semgrep_exit=semgrep.returncode,
                       gitleaks_exit=gitleaks.returncode, semgrep_findings=semgrep_findings, gitleaks_findings=gitleaks_findings)
        save("result.json", result)
        if semgrep_findings < 1 or gitleaks_findings < 1:
            raise RuntimeError("Scanner self-test failed to recognize its deterministic fixture")
        raise RuntimeError("Deliberate synthetic security violation correctly blocks delivery")
    else:
        raise ValueError("Unknown trusted stage")


if __name__ == "__main__":
    try:
        run(sys.argv[1], sys.argv[2:])
    except Exception as error:
        event("stage_failed", stage=sys.argv[1], reason=str(error))
        print(str(error), file=sys.stderr)
        sys.exit(1)
