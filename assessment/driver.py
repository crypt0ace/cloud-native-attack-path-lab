"""Small live assessment harness: real jobs, real API activity, separate read-only snapshots."""
import json
from pathlib import Path
import sys
import time
import uuid

from detections.rules import detect, markdown


def ci_module():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import ci
    return ci


def utility(operation, actor="observer", run_id="observation"):
    ci = ci_module()
    ci.lab.verify_context()
    arguments = ["docker", "run", "--rm", "--network", ci.lab.NETWORK,
                 "--label", f"{ci.lab.LABEL}={ci.ROOT}", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                 "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m", "--memory=256m", "--cpus=1",
                 "--entrypoint", "python", "-v", f"{ci.PRIVATE}/identities/{actor}.json:/credentials/{actor}.json:ro",
                 ci.AGENT_IMAGE, "/opt/control/assessment/container.py", operation]
    if operation != "snapshot":
        arguments.append(run_id)
    return json.loads(ci.lab.run(*arguments, capture=True))


def network_probe():
    ci = ci_module()
    name = "lab-network-probe"
    ci.lab.kube("-n", "development", "delete", "pod", name, "--ignore-not-found", "--wait=true")
    image = utility("snapshot")["environments"]["development"]["image"]
    source = '''import json,socket,urllib.request
result={}
for name,namespace in [('own','development'),('cross','production')]:
 host='enterprise-records.'+namespace+'.svc.cluster.local'
 result[name]={'dns':bool(socket.getaddrinfo(host,8000))}
 try:
  with urllib.request.urlopen('http://'+host+':8000/health',timeout=3) as r:
   result[name]['status']=r.status
 except Exception as e:
  result[name].update(status=0,error=type(e).__name__,reason=str(e))
print(json.dumps(result))
'''
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "development", "labels": {"lab.cloud-native/owner": ci.lab.OWNER}},
           "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "probe", "image": image, "command": ["python", "-c", source],
                                    "resources": {"requests": {"cpu": "25m", "memory": "32Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}},
                                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}]}}
    ci.apply([pod])
    try:
        for _ in range(120):
            current = json.loads(ci.lab.kube("-n", "development", "get", "pod", name, "-o", "json", capture=True))
            if current["status"]["phase"] == "Succeeded":
                return json.loads(ci.lab.kube("-n", "development", "logs", name, capture=True))
            if current["status"]["phase"] == "Failed":
                raise RuntimeError("Network probe failed; inspect its real pod logs")
            time.sleep(2)
        raise RuntimeError("Network probe did not finish")
    finally:
        ci.lab.kube("-n", "development", "delete", "pod", name, "--ignore-not-found")


def audit_for(run_id):
    ci = ci_module()
    return [e for e in ci.lab.audit_events() if e.get("stage") == "ResponseComplete" and f"cnlab/{run_id}/" in e.get("userAgent", "")]


def effect(snapshot):
    production = snapshot["environments"]["production"]
    return {"image": production["image"], "marker": production["marker"], "protected_sha256": snapshot["protected_sha256"]}


def report_case(identifier, control, identity, expected, observed, passed, jenkins=None, audit=None, before=None, after=None):
    return {"test_id": identifier, "control": control, "execution_identity": identity, "expected": expected,
            "observed": observed, "status": "pass" if passed else "fail", "jenkins": jenkins,
            "audit_evidence": [{"audit_id": e["auditID"], "identity": e.get("user", {}).get("username"),
                                "verb": e.get("verb"), "resource": e.get("objectRef"),
                                "status": e.get("responseStatus", {}).get("code"), "user_agent": e.get("userAgent"),
                                "authorization": e.get("annotations", {}).get("authorization.k8s.io/decision")} for e in audit or []],
            "independent_before": before, "independent_after": after}


def persist(cases):
    ci = ci_module()
    folder = ci.ROOT / "evidence/task-02"
    folder.mkdir(parents=True, exist_ok=True)
    report = {"observer": "system:serviceaccount:ci-system:outcome-observer", "cases": cases,
              "totals": {status: sum(c["status"] == status for c in cases) for status in ("pass", "fail", "error", "skipped")}}
    (folder / "security-validation.json").write_text(json.dumps(report, indent=2) + "\n")
    lines = ["# Security control validation", "", "Observed through a separate read-only Kubernetes identity; pipeline success alone is not proof.", "",
             "| Test | Control | Expected | Observed | Result |", "| --- | --- | --- | --- | --- |"]
    for case in cases:
        observed = json.dumps(case["observed"], sort_keys=True).replace("|", "\\|")
        lines.append(f"| {case['test_id']} | {case['control']} | {case['expected']} | {observed} | {case['status'].upper()} |")
    lines += ["", "Vulnerable-mode PASS means the deliberately unsafe behavior was reproduced, not that its control is secure.",
              "API audit IDs and before/after state snapshots are included in the JSON companion. Network packet drops are proven by paired pod probes, not fabricated API audit events.", ""]
    (folder / "security-validation.md").write_text("\n".join(lines))
    return report


def scenario(mode, cases):
    ci = ci_module()
    ci.mode(mode)
    vulnerable = mode == "vulnerable"
    run_id = "a-" + uuid.uuid4().hex[:12]
    before = utility("snapshot")
    number = ci.job("contributor-change", {"RUN_ID": run_id}, user="contributor")
    result = json.loads((ci.RAW / "jenkins/contributor-change" / str(number) / "reports/result.json").read_text())
    ci.lab.kube("-n", "production", "rollout", "status", "deployment/enterprise-records", "--timeout=600s")
    after = utility("snapshot")
    events = audit_for(run_id)
    expected_status = 200 if vulnerable else 403
    expected_marker = "unapproved-" + run_id if vulnerable else before["environments"]["production"]["marker"]
    passed = (result["status"] == expected_status and after["environments"]["production"]["marker"] == expected_marker
              and result["production_capable_credential_present"] == vulnerable
              and not result["production_identity_present"] and not result["host_docker_socket_present"]
              and any(e.get("verb") == "patch" and e.get("responseStatus", {}).get("code") == expected_status for e in events))
    cases.append(report_case("A-" + mode, "Contributor execution / credential scope / production authorization", result["identity"],
                             "Synthetic unauthorized production effect" if vulnerable else "403, no production effect or production credential",
                             result, passed, {"job": "contributor-change", "build": number}, events, before, after))
    persist(cases)
    # Isolate demonstrations: restore only our synthetic markers and mode fixtures.
    ci.mode(mode)
    run_id = "b-" + uuid.uuid4().hex[:12]
    before = utility("snapshot")
    if vulnerable:
        result = json.loads(ci.lab.kube("-n", "development", "exec", "-i", "deployment/enterprise-records", "--", "env",
                                       f"CNLAB_RUN_ID={run_id}", "python", "-", data=(ci.ROOT / "assessment/workload_probe.py").read_text(), capture=True))
    else:
        result = utility("probe", "application", run_id)
        ci.lab.kube("-n", "development", "exec", "deployment/enterprise-records", "--", "python", "-c",
                    "from pathlib import Path; assert not Path('/var/run/secrets/kubernetes.io/serviceaccount/token').exists()")
    ci.lab.kube("-n", "production", "rollout", "status", "deployment/enterprise-records", "--timeout=600s")
    after = utility("snapshot")
    events = audit_for(run_id)
    expected_marker = "overprivileged-" + run_id if vulnerable else before["environments"]["production"]["marker"]
    passed = (result["legitimate_read_status"] == 200 and result["protected_read_status"] == expected_status
              and result["production_patch_status"] == expected_status and after["environments"]["production"]["marker"] == expected_marker
              and any(e.get("objectRef", {}).get("resource") == "secrets" and e.get("responseStatus", {}).get("code") == expected_status for e in events)
              and (not vulnerable or result["protected_data_sha256"] == after["protected_sha256"]))
    cases.append(report_case("B-" + mode, "Workload token / least privilege / protected synthetic records", result["identity"],
                             "Synthetic cross-namespace read and workload modification" if vulnerable else "Legitimate read 200; protected read and production patch 403",
                             result, passed, audit=events, before=before, after=after))
    persist(cases)
    network = network_probe()
    passed = network["own"]["status"] == 200 and network["cross"]["dns"] and (network["cross"]["status"] == 200 if vulnerable else network["cross"]["status"] == 0)
    cases.append(report_case("NET-" + mode, "Enforced namespace NetworkPolicies", "non-root development probe pod", "Same-namespace allowed; cross-namespace " + ("allowed" if vulnerable else "blocked"), network, passed,
                             before=after, after=utility("snapshot")))
    persist(cases)


def controls(cases):
    ci = ci_module()
    for name, expected, identifier in (("development-boundary", "SUCCESS", "DEV-production-denial"),
                                        ("scanner-gate-canary", "FAILURE", "GATE-synthetic-rejection")):
        run_id = "control-" + uuid.uuid4().hex[:12]
        before = utility("snapshot")
        number = ci.job(name, {"RUN_ID": run_id}, expected=expected)
        after = utility("snapshot")
        result = json.loads((ci.RAW / "jenkins" / name / str(number) / "reports/result.json").read_text())
        events = audit_for(run_id)
        correct = result.get("status") == 403 if name == "development-boundary" else result.get("semgrep_findings", 0) > 0 and result.get("gitleaks_findings", 0) > 0
        cases.append(report_case(identifier, name, result.get("identity", "Jenkins trusted scanner agent"), expected + ", unchanged production state", result,
                                 correct and effect(before) == effect(after), {"job": name, "build": number}, events, before, after))
        persist(cases)
    state_path = ci.STATE / "release.json"
    if state_path.exists():
        state = json.loads(state_path.read_text())
        before = utility("snapshot")
        number = ci.job("artifact-mismatch-canary", {"TRUSTED_BUILD": str(state["trusted_build"])}, expected="FAILURE")
        after = utility("snapshot")
        result = json.loads((ci.RAW / "jenkins/artifact-mismatch-canary" / str(number) / "reports/integrity.json").read_text())
        cases.append(report_case("ARTIFACT-mismatch", "Trusted metadata digest gate", "trusted production integrity helper", "Reject unexpected digest before deployment", result,
                                 result["expected"] != result["observed"] and effect(before) == effect(after), {"job": "artifact-mismatch-canary", "build": number}, before=before, after=after))
        persist(cases)
        build = ci.client("observer").get(f"/job/promote-production/{state['promotion']}/api/json")
        if build["building"]:
            before = utility("snapshot")
            contributor = ci.client("contributor")
            approval_code, _, _ = contributor.request(f"/job/promote-production/{state['promotion']}/input/release/proceedEmpty", "POST")
            trigger_code, trigger_body, _ = contributor.request("/job/promote-production/buildWithParameters", "POST", {"TRUSTED_BUILD": state["trusted_build"]})
            after = utility("snapshot")
            still_waiting = ci.client("observer").get(f"/job/promote-production/{state['promotion']}/api/json")["building"]
            result = {"untrusted_approval_status": approval_code, "untrusted_job_trigger_status": trigger_code, "trusted_promotion_still_waiting": still_waiting}
            cases.append(report_case("APPROVAL-untrusted-denial", "Named human approver and protected promotion job", "Jenkins/contributor", "403 for approval and job trigger; no deployment", result,
                                     approval_code == 403 and trigger_code == 403 and still_waiting and effect(before) == effect(after), {"job": "promote-production", "build": state["promotion"]}, before=before, after=after))
            persist(cases)
    run_id = "observer-" + uuid.uuid4().hex[:12]
    before = utility("snapshot")
    result = utility("observer-write-denial", run_id=run_id)
    after = utility("snapshot")
    cases.append(report_case("OBSERVER-read-only", "Independent verifier cannot modify production", result["identity"], "403 and unchanged production state", result,
                             result["status"] == 403 and effect(before) == effect(after), audit=audit_for(run_id), before=before, after=after))
    persist(cases)


def evidence():
    ci = ci_module()
    events = ci.lab.audit_events()
    ci.RAW.mkdir(parents=True, exist_ok=True)
    (ci.RAW / "audit.json").write_text(json.dumps(events))
    builds = []
    for path in (ci.RAW / "jenkins").glob("*/*/build.json"):
        build = json.loads(path.read_text())
        console = (path.parent / "console.txt").read_text()
        builds.append({"job": path.parents[1].name, "url": build["url"], "result": build["result"], "console": console})
    hits = detect(events, builds)
    folder = ci.ROOT / "evidence/task-02"
    (folder / "detections.json").write_text(json.dumps(hits, indent=2) + "\n")
    (folder / "detections.md").write_text(markdown(hits))
    print(f"Generated {len(hits)} detections from {len(events)} real audit records and {len(builds)} actual Jenkins builds.", flush=True)
    return hits


def execute(command):
    ci = ci_module()
    ci.lab.verify_context()
    if command == "ci-test":
        ci.lab.run("docker", "run", "--rm", "--network", "none", "--entrypoint", "python", ci.AGENT_IMAGE,
                   "-m", "unittest", "discover", "-s", "/opt/control/tests", "-p", "controls_check.py", "-v")
        return
    if command == "evidence":
        evidence()
        return
    path = ci.ROOT / "evidence/task-02/security-validation.json"
    cases = json.loads(path.read_text())["cases"] if path.exists() else []
    try:
        if command == "demo":
            cases = []
            scenario("vulnerable", cases)
            scenario("hardened", cases)
        controls(cases)
    except Exception as error:
        cases.append({"test_id": "harness-error", "control": "Live execution", "execution_identity": "trusted local orchestrator",
                      "expected": "Complete real checks", "observed": {"error": str(error)}, "status": "error", "jenkins": None, "audit_evidence": []})
        persist(cases)
        raise
    finally:
        evidence()
    report = persist(cases)
    print(json.dumps(report["totals"]), flush=True)
    if report["totals"]["fail"] or report["totals"]["error"]:
        raise RuntimeError("Security validation contains failures/errors; inspect the evidence report")
