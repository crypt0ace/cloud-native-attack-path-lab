"""Small rules over real API audit events and structured Jenkins console events."""
import json
from pathlib import Path
import re


def detect(audit_events, builds):
    detections = []
    expected_production = {"system:serviceaccount:production:production-deployer"}
    pipeline_events = []
    for build in builds:
        for line in build.get("console", "").splitlines():
            if "CNLAB_EVENT " not in line:
                continue
            try:
                event = json.loads(line.split("CNLAB_EVENT ", 1)[1])
            except json.JSONDecodeError:
                continue
            event["jenkins_url"] = build["url"]
            pipeline_events.append(event)
            mapping = {"security_gate_failed": "failed-security-gate", "artifact_integrity_failed": "artifact-integrity-failure",
                       "production_approval_requested": "production-approval-request", "production_approved": "production-approval-recorded"}
            if event.get("event") in mapping:
                detections.append({"rule": mapping[event["event"]], "event": event, "identity": event.get("identity", "Jenkins fixed job"),
                                   "resource": event.get("image", event.get("stage", build["job"])), "significance": mapping[event["event"]],
                                   "correlation": "Jenkins record only", "evidence": {"jenkins_url": build["url"], "build_result": build["result"]}})
    seen = set()
    for event in audit_events:
        if event.get("stage") != "ResponseComplete" or event.get("auditID") in seen:
            continue
        seen.add(event["auditID"])
        obj = event.get("objectRef", {})
        namespace, resource, name = obj.get("namespace"), obj.get("resource"), obj.get("name")
        identity = event.get("user", {}).get("username", "unknown")
        status = event.get("responseStatus", {}).get("code")
        verb = event.get("verb")
        significance = []
        if namespace == "production" and resource == "deployments" and verb in ("patch", "update"):
            significance.append("unauthorized-production-attempt" if status == 403 else "production-deployment-activity")
            if identity.startswith("system:serviceaccount:") and identity not in expected_production:
                significance.append("unexpected-production-identity")
        if resource == "secrets" and name == "protected-record" and identity.startswith("system:serviceaccount:"):
            significance.append("protected-synthetic-resource-access")
        if status == 403 and identity.startswith("system:serviceaccount:development:") and namespace == "production":
            significance.append("cross-namespace-authorization-denial")
        if resource in ("roles", "rolebindings", "networkpolicies") and verb in ("create", "patch", "update", "delete") and namespace in ("development", "production"):
            significance.append("infrastructure-security-configuration-change")
        if not significance:
            continue
        agent = event.get("userAgent", "")
        # Exact user-agent run identifier links synthetic test activity. Timestamps alone do not.
        exact = [p for p in pipeline_events if p.get("run_id") not in (None, "manual") and f"cnlab/{p['run_id']}/" in agent]
        for rule in significance:
            detections.append({"rule": rule, "event": {"verb": verb, "status": status, "timestamp": event.get("stageTimestamp")},
                               "identity": identity, "resource": f"{namespace}/{resource}/{name}",
                               "significance": rule, "correlation": "confirmed run identifier" if exact else "uncorrelated API event",
                               "evidence": {"audit_id": event["auditID"], "user_agent": agent,
                                            "authorization": event.get("annotations", {}).get("authorization.k8s.io/decision"),
                                            "jenkins_urls": sorted({p["jenkins_url"] for p in exact})}})
    return detections


def markdown(detections):
    lines = ["# Detection results", "", f"{len(detections)} detections from actual Jenkins and Kubernetes records.", "",
             "| Rule | Identity | Resource | Correlation | Evidence |", "| --- | --- | --- | --- | --- |"]
    for item in detections:
        reference = item["evidence"].get("audit_id", item["evidence"].get("jenkins_url", ""))
        lines.append(f"| {item['rule']} | {item['identity']} | {item['resource']} | {item['correlation']} | {reference} |")
    return "\n".join(lines) + "\n"
