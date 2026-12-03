# Kubernetes targets: explicit context on every call

Every kubectl, helm and minikube call in the backend and in the scripts names its cluster. No step depends on the
kubectl current context, and nothing in the platform changes it. The helpers are in `backend/services/kubeTargets.js`.

Why this matters: on 2026-12-03 the DAST test environment failed with "kubectl get namespace failed (exit 1): You
must be logged in to the server (Unauthorized)".
- `aws eks update-kubeconfig` had made `eks-cloudsentinel` the current context, and that cluster had since been
  destroyed.
- The DAST calls had no `--context`, so they went to the dead EKS cluster instead of Minikube.

## Settings

| Setting | Default | Used for |
|---|---|---|
| `DAST_KUBE_CONTEXT` | `minikube` | `kubectl --context` (and `helm --kube-context`) of the DAST test environment and the IaC server dry-run |
| `DAST_MINIKUBE_PROFILE` | the value of `DAST_KUBE_CONTEXT` | `minikube -p` (`image load`, `ip`) |
| `KUBERNETES_MINIKUBE_CONTEXT` | the value of `DAST_KUBE_CONTEXT` | read-only Minikube views (Kubernetes, Secrets, Monitoring pages) |
| `PROMOTE_KUBE_CONTEXT` | `eks-cloudsentinel` | every EKS call |
| `EKS_KUBECONFIG` | `~/.kube/cloudsentinel-eks.yaml` | the file that `aws eks update-kubeconfig --kubeconfig … --alias <context>` writes |

How each cluster's kubeconfig is used:
- **Minikube calls** use the default kubeconfig only.
- **EKS calls** use `KUBECONFIG=<EKS_KUBECONFIG>:<default kubeconfig>`. The EKS file comes first, so a stale
  `eks-cloudsentinel` entry left in the default file by an older `update-kubeconfig` never wins.

## Early check of the DAST test cluster

Before the first cluster step, `deployProject` runs two checks:

1. `kubectl config get-contexts -o name` must list the context.
2. `kubectl --context <ctx> get ns` must succeed.

If either fails, the run stops at once. The error is not retried, and the message replaces the old generic "deploy
failed after 2 attempts". For example:

> Test environment for DAST failed: DAST test cluster 'minikube' is not reachable: there is no kubectl context named
> 'minikube'. Start it with "minikube start -p minikube" or set DAST_KUBE_CONTEXT

## Call sites, by cluster

### Minikube: DAST test environment and IaC dry-run

These calls go through `kubeTargets.dastRunner`, which adds `--context` to kubectl, `-p` to minikube and
`--kube-context` to helm.

| File | Calls |
|---|---|
| `backend/services/deployment.js` (`deployProject`) | new early check: `config get-contexts`, `get ns`; `minikube image load`; `kubectl create --dry-run=client` (security dry-run); `apply`; `rollout restart`; `rollout status`; `get pods`; `get deployment`; `get replicasets`; `get pods` (deployed); `get service`; `minikube ip` |
| `backend/services/kubernetesNamespace.js` | `get` / `create` / `label` / verify namespace (receives the wrapped runner) |
| `backend/services/kubernetesRbac.js` | `apply` of the project RBAC (wrapped runner) |
| `backend/services/kubernetesPolicy.js` (`serverDryRun`) | `apply --dry-run=server`, the IaC / Kyverno dry-run (wrapped runner) |

### Minikube: read-only views and monitoring

| File | Calls | Change |
|---|---|---|
| `backend/services/kubectlJson.js` | `get … -o json` | already used `--context`; now uses the shared setting |
| `backend/services/kubernetesUsage.js` | `get --raw` metrics | same |
| `backend/services/kubernetesInventory.js` | `config view`, `get` | required the **current** context to be minikube; now looks the context up by name |
| `backend/services/secretsInventory.js` | `config get-contexts`, `get namespaces`, `get secrets` | required the **current** context to be minikube; now requires the context to exist |
| `backend/services/threatDetection.js` | `get pods -A`, `get events -A` | had **no** context; now `--context` |
| `backend/services/clusterData.js`, `backend/services/secretsService.js` | Minikube fallback | the shared setting |

### EKS: Promote, auto-deploy, platform install, EKS views and secrets

| File | Calls | Change |
|---|---|---|
| `backend/services/autoDeploy/sharedEnv.js` (`sharedRunner.platform`) | `aws eks update-kubeconfig`; `platform-install.sh`; `monitoring-install.sh` | `--alias <ctx> --kubeconfig <EKS_KUBECONFIG>`; the two `kubectl config use-context minikube` calls are **removed**; every step gets `KUBECONFIG` with the EKS file first |
| `k8s/eks/platform-install.sh`, `k8s/eks/monitoring-install.sh` | kubectl, helm | already `--context` / `--kube-context` (unchanged) |
| `backend/services/promoteStage.js` (`kubeAdapter`) | `apply`, `rollout status` / `undo`, `get`, `port-forward` | already `--context`; now `KUBECONFIG` with the EKS file |
| `backend/services/autoDeploy/kube.js` | `get --raw /readyz`, delete Services and namespace, `get service` | same |
| `backend/services/clusterData.js` (`eksReader`) | `get` | same |
| `backend/services/secretsService.js` | `get`, `patch`, `annotate`, `rollout restart`, `create secret` | same (the EKS file only when the context is the EKS one) |

### Scripts

| File | Change |
|---|---|
| `scripts/start-stack.sh` | `kubectl config use-context` **removed**; checks that the context exists, then runs `kubectl --context <profile> get --raw /readyz`. New `--restart-backend` mode |
| `scripts/run-ml-dast.sh` | `minikube ip -p <profile>`, `kubectl --context <ctx>` (NodePort range) |
| `k8s/demo/run-demo.sh` | every kubectl call passes `--context` (`KUBE_CONTEXT`, else `DAST_KUBE_CONTEXT`, else minikube) |
| `k8s/rbac/project-roles.sh`, `scripts/kyverno-scoped-copy.sh` | print YAML only; no cluster call |

### Not changed

`backend/scripts/zap_runtime_diagnostic.py` and `backend/scripts/fixture_runtime_validation.py` are legacy ZAP
diagnostics. The ZAP code is frozen (CLAUDE.md), and these scripts are not part of the pipeline.

## Tests

- **`backend/test/kube-targets.test.js`**:
  - the argument rewriting;
  - the settings;
  - the early check (missing context, server not answering);
  - **real kubectl** against a temporary kubeconfig whose current context is an unreachable `eks-cloudsentinel`: the
    DAST check and calls still reach a fake Minikube API server, and the current context stays unchanged;
  - the shared-environment platform step (`--alias --kubeconfig`, no `use-context`);
  - a source scan: no `use-context` anywhere in the backend, scripts and k8s, and every `update-kubeconfig` has
    `--kubeconfig`;
  - the views working with a non-minikube current context.
- **`backend/test/deployment-rollout.test.js`**:
  - `deployProject` fails early with the clear, non-retryable message;
  - every kubectl / minikube call names the target, including a custom `DAST_KUBE_CONTEXT`.
