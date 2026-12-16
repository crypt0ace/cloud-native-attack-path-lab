# Cloud-Native Attack Path & Detection Lab

A small local laboratory for studying deployment trust, Kubernetes privilege boundaries, and security telemetry. TASK-01 supplies the infrastructure and a fictional internal FastAPI service. Assessment scenarios and detection tooling come in later phases.

STILL IN DEVELOPMENT.

## Architecture

```mermaid
flowchart LR
    Host[Local Docker host] --> Registry[localhost:15000 registry]
    Registry --> Worker[kind worker]
    API[localhost:16443 Kubernetes API] --> CP[kind control-plane]
    CP --> Audit[Project evidence/audit]
    Dev[localhost:18080] --> D[development service]
    Prod[localhost:18081] --> P[production service]
    Worker --> D
    Worker --> P
```

Dedicated cluster and Docker network: `cloud-native-lab`. Each namespace has one application replica, its own service account, ConfigMap, synthetic Secret, and a narrowly scoped ConfigMap reader Role. Workloads do not mount service-account tokens. The same image is deployed by digest into both environments.

## Prerequisites

Linux amd64, Docker Engine with daemon access, Docker Compose, Git, Python 3, Make, curl, `sha256sum`, `ss`, cgroup v2, at least 4 logical CPUs, 4 GiB available RAM and 8 GiB free storage. The verified host has 8 threads and 18 GiB usable RAM. The Python lock files target Python 3.13/Linux amd64; host Python is used only for standard-library automation.

Pinned versions and image digests are in `infra/versions.json`; Dockerfile pins its Python base separately. Bootstrap installs kind v0.31.0 and kubectl v1.35.0 under `.tools/` after checking official release checksums. This pair uses the [kind-supported Kubernetes 1.35.0 node image](https://github.com/kubernetes-sigs/kind/releases/tag/v0.31.0). No global binaries or host Python packages are installed. Initial downloads require internet access to public open-source registries and release servers; operation has no paid or externally hosted runtime service dependency.

## Setup and teardown

```sh
make bootstrap
make doctor
make up
make test
make build
make deploy
make integration
make status
```

Run commands from this repository with Docker daemon access. A Docker permission error means the invoking session lacks daemon access; use the host's existing approved Docker access mechanism. The scripts do not change group membership or daemon configuration.

```sh
curl http://127.0.0.1:18080/health
curl http://127.0.0.1:18081/version
make down
```

`make up` and `make deploy` can be repeated. `make down` verifies this repository's recorded node IDs, Docker ownership labels, dedicated context, and local API endpoint before deleting the cluster. It removes only that cluster, registry container, and project network. It preserves image caches, project registry data and audit evidence for inspection and reuse. It never prunes Docker resources. Keep `.state/owner.json` while the cluster exists; moving the checkout or losing that file deliberately prevents adopting an existing cluster with the same name.

The dedicated admin kubeconfig is `.state/kubeconfig` (mode 0600), excluded from Git. The default kubeconfig is never read or modified. For manual inspection:

```sh
.tools/kubectl --kubeconfig .state/kubeconfig --context kind-cloud-native-lab get nodes
```

## Commands

| Command | Purpose |
| --- | --- |
| `make bootstrap` | Install checksum-verified project-local kind and kubectl |
| `make doctor` | Check host capacity, dependencies, Docker access, ports, ownership/context |
| `make up` | Create or reconcile the registry and two-node cluster; enable audit logging |
| `make build` | Build and push application; record immutable registry digest |
| `make deploy` | Apply both Kustomize overlays and wait for rollouts |
| `make status` | Show nodes and both environments' resources |
| `make logs` | Show the last 30 application log lines per environment |
| `make audit` | Inspect recent namespace audit records, including after teardown |
| `make test` | Build and execute application and lifecycle guard tests in a container |
| `make integration` | Check live nodes, HTTP, registry pulls, RBAC and real audit events |
| `make down` | Verify and remove only project-owned infrastructure |

## Application endpoints and ports

| Listener | Purpose |
| --- | --- |
| `127.0.0.1:16443` | Kubernetes HTTPS API |
| `127.0.0.1:15000` | Local HTTP development registry |
| `127.0.0.1:18080` | Development application |
| `127.0.0.1:18081` | Production application |

Both environments expose `/health`, `/version`, `/records`, `/docs` and `/openapi.json`. Responses identify the environment. Records and organization names are fictional. JSON request logs contain timestamp, environment, method, path, response status and duration; bodies, query strings and authorization headers are omitted.

## Audit inspection

The API server writes genuine JSON-lines events through a bind mount into `evidence/audit/audit.log`. The [Kubernetes audit policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) uses Metadata level for every request, including Secrets and token endpoints. It captures identity, verb, object/namespace, response status and authorization annotations without request or response values. RBAC and deployment changes are visible as operations, without full object diffs. Rotation retains up to five 20 MiB backups for seven days; evidence survives cluster removal. `make audit`, `make integration` and teardown retrieve root-owned logs through the owned node and save a readable `evidence/audit/export.jsonl`. Audit data includes host/user metadata, so raw files and exports are Git-ignored.

```sh
make audit
make integration  # creates/deletes a uniquely named real ConfigMap and correlates audit events
python3 -m json.tool evidence/task-01/live-audit-events.json
```

The integration command also reads a synthetic Secret as admin and attempts a denied service-account read, checking that metadata-only events include the denial. Its extracted real events are saved for review. No sample event is substituted for live verification.

## Layout and limitations

`app/`, `tests/`, `scripts/`, `infra/kind/`, `infra/registry/`, `infra/kubernetes/base/`, `infra/kubernetes/overlays/{development,production}/`, `docs/` and `evidence/` contain implemented functionality. Future assessment, pipeline and detection directories should be added with working features, rather than empty scaffolding. Future vulnerable/hardened overlays can reuse the base without changing this baseline.

This is a single-host development lab, not production infrastructure. kind nodes are privileged Docker containers and Docker access is highly privileged. Localhost publishing limits host listeners; node/container IPs remain reachable on Docker networks by the host and attached containers. Default kind networking does not enforce NetworkPolicies, so namespaces and RBAC do not provide network isolation. There is no ingress, TLS for the local registry, application authentication, persistent business database, metrics-server, centralized log shipping, or tamper-resistant evidence storage. Synthetic Secrets are deliberately visible in Git and are not mounted into the application. Future phases must avoid replacing them with real credentials. Kubernetes patches and dependency updates require an explicit compatibility recheck; pinned versions are reproducible, not a claim of current vulnerability status.

The dedicated Docker network uses kind's experimental network override and emits an upstream warning. Initial image extraction on slower secondary drives can take several minutes; lab initialization allows ten minutes for kubeadm and kubelet runtime operations. The current Starlette TestClient emits a deprecation warning for its supported `httpx` backend; it does not affect application runtime.

Executed checks, evidence, resource measurements and any limitations of validation are recorded in [the TASK-01 implementation report](docs/IMPLEMENTATION_REPORT_TASK_01.md).
