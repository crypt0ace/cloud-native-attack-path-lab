# TASK-01 implementation report

Date: 16 December 2026 (Asia/Karachi). Repository: `/lab/projects/cloud-native-attack-path-lab`.

## Implementation summary

Implemented a project-owned two-node kind cluster, local registry, dedicated kubeconfig, Kubernetes API audit logging, a small FastAPI enterprise-record service, development/production Kustomize overlays, a Make interface, automated application and lifecycle guard tests, and live verification scripts. All records, organization names and Secret fixtures are fictional. No Jenkins, Falco, Trivy, assessment scenarios, advanced detections, frontend or external production integrations were added.

**Completed and live-verified.** The lab is left running with both environments healthy. All requested acceptance checks were executed successfully after the documented fixes. No required check was skipped, and no implementation blocker remains.

## Environment verification and versions

- Repository exists and is writable; it initially contained only Git and reserved environment directories, with no commits or application files. No AGENTS.md instructions were found.
- Ubuntu 26.04.1 LTS, x86_64; Intel Core i5-1035G1, 4 cores / 8 threads.
- Approximately 18.59 GiB usable RAM; initially about 13 GiB available. `/lab` is ext4 with approximately 843 GiB initially free.
- Docker Engine client/server 29.10.0, Compose v5.8.0, containerd host runtime v2.4.2, cgroup v2, systemd cgroup driver.
- Git 2.53.0 and host Python 3.14.4 were already installed. kind and kubectl were absent.
- Installed only repository-local, checksum-verified kind v0.31.0 and kubectl v1.35.0 (bundled Kustomize v5.7.1). No system packages or existing Python environments were changed.
- Node: `kindest/node:v1.35.0@sha256:452d707d4862f52530247495d180205e029056831160e22870e37e3f6c1ac31f`, explicitly supported by the selected kind release.
- Python base: `python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3`.
- Registry: `registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e`.
- Application: FastAPI 0.168.1, Uvicorn 0.57.0; tests: pytest 9.2.0 and HTTPX 0.28.1. All transitive packages and artifact hashes are pinned in the requirements files for Python 3.13/Linux amd64. HTTPX 0.28.1 satisfies the selected Starlette TestClient compatibility range.
- Initial Docker/port inspection failed under the tool sandbox; authorized elevated execution succeeded. No host permission, Docker daemon, group or unrelated-service configuration was changed.

## Architecture decisions

The `cloud-native-lab` cluster has one control-plane and one worker on a dedicated project-owned Docker bridge. Both application namespaces schedule onto the worker. The dedicated `.state/kubeconfig` is used explicitly for every kubectl request; scripts verify the current context and API endpoint before operations, and record/check full Docker node IDs before adopting or deleting a cluster. Registry/network ownership labels bind them to the absolute repository path. Conflicting or unowned resources are rejected.

The registry is published on loopback, with project-directory storage in `evidence/registry/`. Each node maps `localhost:15000` to the registry container using containerd hosts.toml. Build pushes locally and records the registry digest; deploy substitutes that immutable digest into both rendered overlays. No kind image-loading shortcut substitutes for the registry workflow.

The FastAPI service has health, version and synthetic-record endpoints. Each environment has a dedicated ServiceAccount, named ConfigMap-only reader Role/RoleBinding, ConfigMap and unused synthetic Secret. Restricted Pod Security admission, UID/GID 10001, dropped capabilities, no privilege escalation, RuntimeDefault seccomp, a read-only root filesystem and disabled token automount are configured. Each application requests 50m CPU / 64 MiB and is limited to 250m CPU / 128 MiB, with health probes.

The API-server audit policy logs Metadata for all operations. It includes identities, object/namespace references, statuses and authorization annotations, including deployment, RBAC, Secret and namespace operations. Bodies are omitted everywhere to avoid leaking credentials copied into workloads or ConfigMaps. Evidence is host-mounted, rotated at 20 MiB with five backups and seven-day retention. Retrieval uses Docker access to read root-owned files and writes a user-readable export before teardown.

## Files created

- Application: `app/__init__.py`, `app/main.py`, `Dockerfile`, `.dockerignore`, `requirements.txt`, `requirements-dev.txt`.
- Infrastructure: `infra/versions.json`, `infra/kind/{cluster.yaml.tmpl,audit-policy.yaml}`, `infra/registry/hosting.yaml`, `infra/kubernetes/base/{kustomization,deployment,service,access,fixtures}.yaml`, and each environment's `infra/kubernetes/overlays/<environment>/{kustomization,namespace}.yaml`.
- Automation: `Makefile`, `scripts/bootstrap.sh`, `scripts/lab.py`, `scripts/verify-idempotency.py`, `scripts/verify-unrelated.py`.
- Tests: `tests/test_app.py`, `tests/test_lifecycle_guards.py`.
- Documentation: `README.md`, this report; `.gitignore` excludes credentials, tools, Python caches, registry storage and raw audit files.
- Execution artifacts: command logs and snapshots under `evidence/task-01/`; generated kubeconfig, ownership/config/image state under `.state/`; pinned executables under `.tools/`. All project-specific persistent files remain in this repository. Docker's existing daemon-managed image caches and kind's node volumes use its existing `/lab` storage.

Empty pipeline, detection and assessment scaffolding was intentionally omitted. Future phases can add overlays and working features in those directories.

## Executed commands and evidence

Environment: `pwd`, repository/instruction inspection, `git status`, `docker version`, `docker compose version`, `docker ps -a`, `docker network ls`, `docker info`, `ss -ltn`, `lscpu`, `nproc`, `free`, `df`, dependency executable checks, Python/Git version checks. Official release/PyPI metadata and official image digests were retrieved before pinning.

Implementation checks: `make bootstrap`, containerized pip dry-run resolution, `bash -n scripts/bootstrap.sh`, `python3 -m compileall -q app scripts tests`, both `kubectl kustomize` renders and `git diff --check`.

Lifecycle/live commands were executed as listed below. Evidence logs preserve actual output, including the failed first startup. Additional final commands captured all pods, actual Docker bindings, endpoint responses, CPU/memory cgroup values, Docker stats, host memory and free storage.

## Automated and integration results

- Executed: initial `make test`: **11 passed**, one Starlette HTTPX TestClient deprecation warning, 0.55 seconds of test execution (image build/start took longer).
- Failed: initial `make up` hit kubeadm's default four-minute control-plane deadline. containerd/kubelet diagnostics showed slow image extraction and two-minute runtime request cancellations. The failed nodes were cleaned up by kind; only the owned registry/network remained.
- Fix: configured ten-minute kubelet runtime and kubeadm initialization deadlines, plus a five-minute kind readiness wait. `effective-timeouts.txt` confirms the generated settings. Retry succeeded: both nodes became Ready and both environment rollouts completed. First live checks, teardown, repeated teardown, post-teardown audit inspection, clean recreation and the second full live integration run all passed.

- Executed: revised automated suite: **11 passed**, one deprecation warning, 0.50 seconds of test execution (`unit-tests-final.txt`).
- Executed: `make doctor`, `make build`, `make deploy`, `make status`, `make logs`, `make audit` and first `make integration`: all succeeded. Live checks validated both Ready nodes, all six HTTP environment/endpoint combinations, registry tag/digest pulls, UID 10001, read-only root filesystems, absent service-account token mounts, same-namespace allowed ConfigMap reads, denied Secret reads and denied cross-namespace ConfigMap access.
- Executed: `python3 scripts/verify-idempotency.py`: repeated up/deploy retained the exact node, registry and pod IDs; changing the dedicated kubeconfig to an unexpected context blocked live teardown before any deletion. The original kubeconfig was restored.
- Executed: unrelated-resource comparisons retained 16 original containers, six original networks and three unrelated volumes. Container comparison covers IDs, names, images, states, published ports and network memberships.

- Executed: `make down` and a second `make down`: both succeeded. Explicit assertions confirmed no project nodes, registry container or project network remained; the dedicated kubeconfig was removed and nonempty audit evidence remained. `make audit` still read 4,391 genuine records after removal.
- One validation-helper failure was investigated: it initially compared the textual order of Docker network names. A fresh inventory showed no changed fields; the helper now compares port/network memberships as sets. The corrected post-teardown check passed for all original containers/networks and all three recorded unrelated volumes. This changed the comparison logic, not any infrastructure. Actual inventories and ordering observations are saved alongside the check output.

## Exposed ports and resource ownership

| Host listener | Owned resource |
| --- | --- |
| `127.0.0.1:16443` | `cloud-native-lab-control-plane`, Kubernetes HTTPS API |
| `127.0.0.1:15000` | `cloud-native-lab-registry`, local registry HTTP |
| `127.0.0.1:18080` | Worker NodePort 30080, development service |
| `127.0.0.1:18081` | Worker NodePort 30081, production service |

The two nodes are `cloud-native-lab-control-plane` and `cloud-native-lab-worker`. Each application namespace has one Deployment/Pod/Service, one application ServiceAccount, one ConfigMap reader Role/RoleBinding, one enterprise ConfigMap and one synthetic Secret. Kubernetes also creates its normal default service account and root-CA ConfigMap. Full inventory is in `status-first.txt`; final recreated-state inventory is in `status-final.txt`, `all-pods-final.txt` and `final-container-bindings.json`. The application is not published through an ingress or external load balancer.

## First genuine audit evidence

`evidence/task-01/live-audit-events-first.json` contains extracted live API-server records, correlated to ConfigMap `audit-check-1797409675161476068`:

| Audit ID | Operation | Status | Authorization |
| --- | --- | --- | --- |
| `f60d7d1a-eb68-433c-970f-e3d328f5f340` | ConfigMap create | 201 | allow |
| `976c18dc-0138-4f88-a4db-7128b4f3cd0d` | ConfigMap delete | 200 | allow |
| `66a477c1-f099-4fae-8a47-dac888374d57` | Synthetic Secret read | 200 | allow |
| `f2406b94-1b92-494e-aa31-ba47969da270` | Impersonated application service-account Secret read | 403 | forbid |

These are actual API-server audit IDs, not generated example records. All parsed events were checked for Metadata level and absence of requestObject/responseObject fields. `make audit` inspected 4,257 real events, including 169 namespace events at that snapshot; totals increase as the lab runs. The test impersonates the application service account using the local admin identity, so the raw denied event includes both user and impersonatedUser.

## First running resource measurements

`resources-running-first.txt` recorded control-plane 559.8 MiB / 11.46% CPU, worker 218.4 MiB / 4.07% CPU and registry 12.92 MiB / 0% CPU: about 791 MiB total Docker-accounted memory. CPU percentages are one short sample, not a benchmark. Earlier bootstrap measurements and host memory/storage snapshots are retained separately.

## Final acceptance results

| Check | Executed result | Evidence under `evidence/task-01/` |
| --- | --- | --- |
| Cluster starts | PASS, including clean recreation | `up-retry.txt`, `up-recreated.txt` |
| All expected nodes Ready | PASS, control-plane and worker | `status-final.txt` |
| Both environments deploy | PASS, 1/1 available in each | `deploy-final.txt`, `status-final.txt` |
| Local registry workflow | PASS, build/push and digest-based pod pulls | `build-final.txt`, `integration-final.txt` |
| Health endpoints | PASS, localhost HTTP 200 with expected environment | `endpoint-responses-final.json` |
| Environment distinction | PASS for health/version/records in both namespaces | `integration-final.txt`, endpoint JSON |
| Genuine audit telemetry | PASS, create/delete plus metadata-only Secret reads and denial | `live-audit-events.json`, `audit-inspection-final.txt` |
| Lifecycle interface | PASS, all nine requested commands and bootstrap/integration | command-specific logs; `down.txt`, `down-repeat.txt` |
| Repeat setup | PASS, unchanged node/registry/pod IDs | `idempotency.txt`, `idempotency-identities.json` |
| Unrelated resources untouched | PASS, 16 containers, six networks, three volumes | `unrelated-final.txt`, baseline inventories |

Additional executed checks passed: all 13 application/system pods were Running with every container Ready; all four Docker host port bindings were exactly `127.0.0.1`; and both live application cgroups exposed `memory.max=134217728` and `cpu.max=25000 100000`, confirming the configured 128 MiB / 250m caps. Runtime UID was 10001. Both application pods had zero restarts at the final snapshot.

Automated suites: initial **11 passed** (0.55s), revised **11 passed** (0.50s), each with one non-fatal TestClient deprecation warning. No automated application test failed. Earlier infrastructure/check-helper failures and their corrections are explicitly recorded above. **Skipped required checks: none.** Cross-platform execution, vulnerability scanning, later-phase tooling and network-policy enforcement were not part of this task's validation.

The final deployed image is:

`localhost:15000/enterprise-records@sha256:4539f4b236f41a7927c973129db90f2e454b555c8f5a57854993a1b2856a73ab`

The rebuilt Docker context excludes host Python bytecode caches. The recreated cluster pulled this final digest through the localhost registry and both environments passed the live suite again. `endpoint-responses-final.json` contains the actual synthetic records and environment-specific responses.

Fresh final-cluster ConfigMap `audit-check-1797410616711854377` produced create event `08bea9b6-b8f0-4d56-8928-c774eaa35afb` (201) and delete event `cf58a3ff-572e-4183-ad2b-5c8308072cc9` (200). The final audit inspection read **8,267 genuine events**, **363** in application namespaces. Counts describe that snapshot, not a fixed expected total.

Final running containers: control-plane `26936f906f44`, worker `68f90d8b7f0f`, registry `c68e4725f38b` (full IDs and mappings in the bindings JSON). The node runtime is containerd 2.2.0, separate from the host Docker runtime's containerd 2.4.2. Final Docker-accounted memory was **551 MiB + 216.3 MiB + 23.52 MiB = about 791 MiB**. Sample CPU was 12.67%, 1.75% and 0.02% respectively; these are short observations rather than benchmark claims. See `resources-running-final.txt`, `memory-final.txt`, `storage-final.txt` and `ports-final.txt` for measurements. The controller-manager's two bootstrap restarts remained at two, with its last restart over eight minutes before the final all-pods snapshot; it was healthy throughout final application verification.

The initial slow-storage failure is resolved by the scoped timeout settings. The only remaining observations are the documented cold-start latency, transient bootstrap restarts/runtime warnings, test-backend deprecation, and architectural limitations below. There are no remaining task blockers. The dedicated lab is intentionally left up for inspection; `make down` performs the verified teardown while retaining evidence.

## Limitations and next steps

This is a local training foundation, with no real external targets or credentials. Namespaces/RBAC do not enforce network separation under kind's default CNI. The registry is local HTTP without authentication; kind nodes are privileged containers. Docker-network peers/host access to container IPs is distinct from loopback host port publishing. Metadata audit logging does not preserve object diffs or prove application logins. Audit evidence is local and mutable; exports and raw logs can include host/user metadata.

The dedicated Docker network uses kind's experimental override and emits an upstream warning. Slow secondary-drive extraction needs generous initialization timeouts. Locks target the tested Linux amd64/Python 3.13 platform. The pinned Kubernetes patch is a compatibility baseline; no vulnerability scan or claim of current security patch status is made. The TestClient deprecation warning remains non-fatal. No metrics-server is installed; resource measurements use Docker/host tools. During the first bootstrap, the controller-manager restarted twice while storage was slow, then remained running through application and repeat-setup checks. The node runtime also emitted hugetlb counter parsing warnings on this host; workload startup, security-context and HTTP checks still passed. Final resource snapshots are retained for review.

Next phases: add a narrowly scoped deployment-trust pipeline/scenario; introduce explicit vulnerable/hardened overlays; then implement small audit-based detections and reproducible assessment evidence. Evaluate a NetworkPolicy-capable CNI only when the scenario requires network enforcement. Recheck image/version compatibility when upgrading pins, and migrate the test backend when its replacement is adopted.

## Reference documentation

- [kind v0.31.0 supported node images](https://github.com/kubernetes-sigs/kind/releases/tag/v0.31.0)
- [kind local registry integration](https://kind.sigs.k8s.io/docs/user/local-registry/)
- [Kubernetes audit logging and policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [kubeadm configuration and timeout migration](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/)
