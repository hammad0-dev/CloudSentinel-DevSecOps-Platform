# EKS live test runbook: project 29 (one session)

One live session on AWS `ap-south-1`. It recreates the shared `aws-demo` environment, provisions project 29 through
the engine (Analyze, Confirm, Plan, approve the plan hash, Apply), promotes project 29 through the pipeline
(`promote_target=eks`, `promote_approval=manual`), runs the checks, destroys everything and runs the leftover check.

- Project 29: `test1`, repository `cloudsentinel-test-python-clean`, one-tier Python/Flask. The engine record is
  CONFIRMED: one component `app`, port 8080, `public: true`, no secret env vars, no database.
- Background: `docs/eks-deployment.md` (design and the previous run), `docs/eks-cost-gate.md` (unit prices),
  `docs/promote-stage.md` (promote decision table).
- Times are PKT (UTC+5). The AWS account ID is written as `<account-id>`. Never paste it, an ARN, the alert address
  or a token into chat, commits or evidence files.
- Everything in sections 5 to 8 creates, changes or deletes billable resources. Only section 2 (pre-flight) has been
  run. **Nothing starts without an explicit "go".**

## 1. Cost, node type and hard stop

### Per hour (unit prices from `docs/eks-cost-gate.md`, AWS Price List API, 2026-11-23)

| Line | $/hour | Note |
|---|---|---|
| Shared environment (EKS control plane $0.10, 2 x m7i-flex.large $0.2015, NAT gateway + data, 1 public IPv4, CloudWatch logs, KMS, EBS) | 0.53 | the cost gate's "shared environment alone" figure |
| Project 29: 1 internet-facing NLB ($0.0239 + about 1 LCU $0.006) + 2 public IPv4 (one per public subnet, $0.005 each) | 0.04 | only if the LoadBalancer Service is created (see "Public LoadBalancer or internal only" below) |
| Project 29: 1 Secrets Manager secret, ECR storage, 1 log group | < 0.001 | |
| **Total, public NLB** | **about 0.57** | upper estimate **0.77** if EKS audit logging is 3x the estimate (+$0.20/h, as in the cost gate) |
| **Total, internal only (ClusterIP)** | **about 0.53** | upper estimate 0.73 |

### 3-hour session

| | Estimate | Upper estimate |
|---|---|---|
| With the public NLB | **$1.71** | **$2.31** |
| Internal only | $1.59 | $2.19 |
| Every extra hour | +$0.57 | +$0.77 |

The NLB exists only from the promote step to the destroy step (about 1 hour), so the real difference is about
$0.04 to $0.12 per session. These are estimates, not a bill. There is no RDS (project 29 has no database) and no
GuardDuty (`enable_guardduty = false`; the Paid plan would allow it, but it is not part of this session).

### Public LoadBalancer or internal only

**Yes, the generated workload creates a public load balancer.** Project 29's only component is `public: true`, so
`backend/services/eksManifests.js` emits a `type: LoadBalancer` Service with the annotations
`aws-load-balancer-type: nlb` and `aws-load-balancer-scheme: internet-facing` (`backend/services/deployment.js`). It
listens on port 80 (to container port 8080) and has no `loadBalancerSourceRanges`, so it is open to the whole
internet while it exists. EKS creates it within minutes of the promote step's `kubectl apply`. The Paid plan no
longer refuses it; whether AWS accepts it is first seen in that step.

**Internal only (ClusterIP + port-forward) cannot be chosen by a setting today.** The Service type is fixed by the
generator. Two ways to get it:

1. **Small code change before the session (recommended if you want internal only):** a setting that makes the
   generator emit `ClusterIP` for public components. The promote health check already uses port-forward, so nothing
   else changes. This needs a separate branch with tests.
2. **No code change:** after promote, `kubectl patch svc p29-app -p '{"spec":{"type":"ClusterIP"}}'` (section 9).
   The NLB is created first and then deleted, so this limits exposure but does not avoid the NLB; it would come back
   on the next promotion.

Saving: about $0.04/hour, so $0.04 to $0.12 for this session. The public NLB is also the missing live evidence for
Module 8 FE-3 ("publicly reachable application endpoint", partly met because the Free plan refused load balancers).
Unless you need internal only for exposure reasons, keeping the NLB costs very little and closes that gap.

### Node type

2 x **m7i-flex.large** (2 vCPU, 8 GiB, $0.10075/hour each), managed node group min 2 / max 3, AL2023, Kubernetes 1.36
(`terraform/environments/aws-demo/aws-demo.tfvars`). The previous run used 18 + 17 pods of 29 per node with three
projects and the full platform, so project 29 alone fits easily.

### Budget and credits

- The only budget is `eks`: monthly, USD 10, one email notification at ACTUAL > 80 % (USD 8). On 2026-11-28 it showed
  actual 0.00 and forecast 0.32, even after the 6 h 47 min run of 2026-11-25/26. Most likely credits are netted out
  or the billing data has not caught up; that can't be told apart from here.
- So **the budget is not a stop for this session.** A 3-hour session ($1.7 to $2.3) cannot reach USD 8, and billing
  data lags by hours. The hard stop below is the control.
- Credits: the cost gate assumed $94 remaining on the Free plan (2026-11-23). Check **Billing > Credits** in the
  console after the upgrade; the profiles used here cannot read credits.

### Hard stop

Previous measurements: shared plan 35 s, shared apply 12 min 24 s, project apply 33 s (one-tier); Stage 7 destroy
53 min for three projects (shared destroy alone 14 min).

| Time from T0 (shared apply starts) | Step |
|---|---|
| 0:00 to 0:15 | shared apply (section 5.2) |
| 0:15 to 0:40 | kubeconfig, platform and monitoring install (5.3) |
| 0:40 to 1:00 | project 29 infrastructure (5.4) |
| 1:00 to 1:20 | pipeline run with promote (5.5) |
| 1:20 to 2:00 | checks (section 6) |
| **2:00 = HARD STOP** | **start the destroy, whatever state the checks are in** |
| 2:00 to 2:45 | destroy and leftover check (sections 7 and 8) |
| 2:45 to 3:00 | buffer |

Write T0 and the hard-stop time into the evidence file when the shared apply starts. Example: T0 14:00 means destroy
starts at 16:00 at the latest, and nothing billable is left by 17:00.

## 2. Pre-flight (run 2026-11-28, read-only)

| Check | Result |
|---|---|
| `cloudsentinel-dev` session (`aws sts get-caller-identity`) | valid; IAM user `cloudsentinel-dev`; account equals the engine's pinned account |
| `cloudsentinel-admin` session | valid; IAM user `cloudsentinel-admin`; same account |
| Budget alert | budget `eks` exists: USD 10 monthly, 1 notification (ACTUAL > 80 %), 1 EMAIL subscriber; actual 0.00, forecast 0.32 |
| Alert email file `~/.config/cloudsentinel/alert-email` | readable, non-empty, mode 600, owner hammad, looks like an address (contents not printed) |
| `local.tfvars` | gitignored |
| EKS clusters, ALB/NLB, classic ELB, NAT gateways (pending/available), RDS instances | **0 in ap-south-1, 0 in us-east-1** |
| EC2 instances, Elastic IPs, EBS volumes | 0 in both regions |
| Non-default VPCs | ap-south-1: 10.0.0.0/16 only (project 13, pre-existing, not part of this session); us-east-1: none |
| Shared Terraform working copy `~/cs-iac/terraform/environments/aws-demo` | state empty (0 resources, serial 217); `*.tf`, tfvars, lock file and `k8s/eks/` identical to master |
| Engine record for project 29 | CONFIRMED, one-tier, state empty; the 2026-11-26 plans were rejected because the cluster did not exist |
| Apply gate today | closed: `INFRA_APPLY_ENABLED` not set in `backend/.env`; no `KILL_SWITCH` file |
| Promote settings, project 29 | migration 024 applied; `promote_target=none`, `promote_approval=manual` |
| `PROMOTE_*` variables in `backend/.env` | not set |
| Running backend | started from `~/cs-gaps/backend` (branch `fix/srs-gaps`); it lacks the shared-cluster precheck from PR #30 |
| kubectl | current context `minikube`; context `eks-cloudsentinel` exists but points at the destroyed cluster |
| Live IAM vs repository | `cloudsentinel-dev-container-guardrails` (v1) identical; `cloudsentinel-dev-container` live v3 lacks `eks:ListClusters` (section 4) |

Re-run the two session checks right before "go"; `aws login` sessions are short-lived:

```bash
aws sts get-caller-identity --profile cloudsentinel-dev   --query Arn --output text | sed -E 's/[0-9]{12}/<account-id>/'
aws sts get-caller-identity --profile cloudsentinel-admin --query Arn --output text | sed -E 's/[0-9]{12}/<account-id>/'
```

## 3. Settings to turn on

### Backend `.env` (`~/CloudSentinel/backend/.env`, never committed)

| Variable | Value | Why |
|---|---|---|
| `INFRA_APPLY_ENABLED` | `true` | apply and destroy are refused without it |
| `INFRA_KILL_SWITCH` | leave unset (any value but `on`) | `on` blocks apply and destroy |
| `INFRA_AWS_PROFILE` | `cloudsentinel-dev` (default) | engine plan/apply/destroy profile |
| `EKS_CLUSTER_NAME` | leave unset (default `cloudsentinel-eks`) | |
| `PROMOTE_KUBE_CONTEXT` | `eks-cloudsentinel` | kubectl context used by promote, always passed as `--context` |
| `PROMOTE_AWS_ACCOUNT` | `<account-id>` | must equal the engine's pinned account |
| `PROMOTE_AWS_REGION` | `ap-south-1` | |
| `PROMOTE_REGISTRY` | `<account-id>.dkr.ecr.ap-south-1.amazonaws.com` | |
| `PROMOTE_AWS_PROFILE` | `cloudsentinel-dev` | ECR push |
| `PROMOTE_HEALTH_PATH` | `/health` | the app has `/` and `/health` |
| `PROMOTE_ROLLOUT_TIMEOUT_SECONDS` | `300` | first pull from ECR onto new nodes (default 180) |
| `DAST_ACTIVE_ENABLED` | leave unset | if `true`, promote also requires an Active DAST stage |

A missing or wrong `PROMOTE_*` value makes the stage `SKIPPED` ("target unavailable"), not a failure.

### Kill-switch file (works without a restart)

`~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH`. The gate is checked again on every apply and destroy, so
the file stops the engine at once:

- Create it right after the backend restart: `touch ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH`.
- Remove it only for the project apply (5.4) and the project destroy (7.3); create it again right after each.
- The promote stage with `manual` approval does not need the gate when the infrastructure is already APPLIED.
- At the end, remove `INFRA_APPLY_ENABLED` and the `PROMOTE_*` lines and restart the backend.

### Per project (database, through the API)

`promote_target=eks`, `promote_approval=manual` with `PUT /api/infrastructure/29/promote-settings` (owner only;
there is no UI for it). Migration 024 is already applied.

### Shell (shared Terraform)

`AWS_PROFILE=cloudsentinel-admin`. `scripts/eks-shared-plan.sh` reads the alert address from
`~/.config/cloudsentinel/alert-email` and never prints it.

## 4. IAM for this flow

| Who | Needs | Status |
|---|---|---|
| `cloudsentinel-dev` (engine) | `eks:DescribeCluster` on `cloudsentinel-eks`; `iam:GetOpenIDConnectProvider`; ECR create/describe/tag/delete on `cloudsentinel/p-*`; Secrets Manager create/describe/tag/delete on `cloudsentinel/*`; log groups `/cloudsentinel/projects/*`; IRSA role `cloudsentinel-p*-irsa` only with the boundary | in live v3 |
| `cloudsentinel-dev` (shared-cluster precheck, PR #30) | `eks:ListClusters` (no resource-level permissions, so `Resource: "*"`, region-scoped) | **missing in live v3.** Optional: without it the precheck falls back to `eks:DescribeCluster`, which v3 has |
| `cloudsentinel-dev` (promote) | `ecr:GetAuthorizationToken`; `BatchCheckLayerAvailability`, `InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`, `PutImage`, `DescribeImages`, `BatchGetImage` on `cloudsentinel/p-*` | in live v3 |
| Load balancer | none for `cloudsentinel-dev`. The NLB is created and deleted by EKS, which uses the **cluster IAM role**. The EKS module attaches `AmazonEKSClusterPolicy`, which includes the Elastic Load Balancing and security-group actions | no change |
| kubectl, Helm, promote apply | the `eks-cloudsentinel` context authenticates as `cloudsentinel-admin`, the cluster creator (`enable_cluster_creator_admin_permissions = true`) | no change |
| Leftover checks, shared apply and destroy | `cloudsentinel-admin` | no change |

**To publish (you, in the IAM console):** `terraform/docs/policies/cloudsentinel-dev-container.json` as a new
default version (v4) of the managed policy `cloudsentinel-dev-container`. The live policy has 3 versions (IAM allows
5), and the file is 5,977 of 6,144 characters. The only difference from live v3: `eks:ListClusters` was added, and
the statement `Ec2DescribeHasNoResourceLevelPermissions` was renamed `ReadOnlyNoResourceLevelPermissions`. No other
policy needs a change; the guardrails policy is identical to the repository.

## 5. Session steps

Check the clock against the hard stop before each step.

### 5.1 Local stack from master (before T0, free)

```bash
# 1. backend .env: add the section 3 variables (editor; do not echo values)
# 2. jq is not installed on this machine; the API snippets below use it (or use the Cloud page instead)
sudo apt-get install -y jq
cd ~/CloudSentinel && git pull --ff-only
CS_BACKEND_DIR=~/CloudSentinel/backend scripts/start-stack.sh --restart   # expect "backend: starting from /home/hammad/CloudSentinel/backend"
scripts/start-stack.sh --status
touch ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH
```

Then check that `GET /api/infrastructure/29/workload` shows `applyEnabled: false` with the blocker "Kill switch file
present".

### 5.2 Shared environment (T0)

```bash
aws login --profile cloudsentinel-admin
bash ~/cs-iac/scripts/eks-shared-plan.sh           # refreshes local.tfvars (your /32), plans; free
#   expect "alert email: set", "Plan: 82 to add, 0 to change, 0 to destroy" (or the current count) and a sha256
cd ~/cs-iac/terraform/environments/aws-demo
AWS_PROFILE=cloudsentinel-admin terraform show -no-color shared.tfplan | grep -cE '^\s+# .* will be (updated|destroyed|replaced)'   # expect 0
date '+T0 %F %T PKT'                               # record T0 and T0+2:00 (hard stop)
AWS_PROFILE=cloudsentinel-admin terraform apply shared.tfplan
```

Stop if AWS refuses a resource with a plan or subscription error (`OperationNotPermitted`,
`SubscriptionRequiredException`). Then go to section 7.5.

After the apply, click the SNS confirmation link in the email.

### 5.3 Cluster access and platform

```bash
# Own kubeconfig file for EKS: the default kubeconfig and its current context (minikube) are never touched
# (docs/kube-contexts.md). Every EKS command below names the file and the context.
export EKS_KUBECONFIG=~/.kube/cloudsentinel-eks.yaml
aws eks update-kubeconfig --region ap-south-1 --name cloudsentinel-eks --profile cloudsentinel-admin --alias eks-cloudsentinel --kubeconfig "$EKS_KUBECONFIG"
KUBECONFIG="$EKS_KUBECONFIG" kubectl --context eks-cloudsentinel get nodes        # 2 Ready
cd ~/CloudSentinel
export KUBECONFIG="$EKS_KUBECONFIG:$HOME/.kube/config"   # this shell only; both install scripts pass --context / --kube-context
k8s/eks/platform-install.sh eks-cloudsentinel "$(terraform -chdir=$HOME/cs-iac/terraform/environments/aws-demo output -raw eso_role_arn)"
k8s/eks/monitoring-install.sh eks-cloudsentinel
kubectl config current-context                       # must print minikube
```

### 5.4 Project 29 infrastructure (engine)

Use the Cloud page (Workload infrastructure panel) or the same API calls with your login token (`$CS_TOKEN`; never
paste it into chat):

```bash
API=http://localhost:3000/api/infrastructure/29/workload; H=(-H "Authorization: Bearer $CS_TOKEN" -H 'Content-Type: application/json')
aws login --profile cloudsentinel-dev
curl -s -X POST "${H[@]}" $API/analyze  | jq '{status, classification: .classification.result}'     # CONTAINER
curl -s -X POST "${H[@]}" $API/confirm -d '{"architecture":"one-tier"}' | jq .status                # CONFIRMED
curl -s -X POST "${H[@]}" $API/plan     | jq '{status, hash: .plan.hash, n: (.plan.summary|length), types: [.plan.summary[].type]}'
```

Expect `AWAITING_APPROVAL` with **5 creates**: ECR repository, IAM role, IAM role policy, Secrets Manager secret and
CloudWatch log group, all for `p-29`. If it says "The shared EKS environment is not running; create it first", 5.2
is not done. Read the plan summary, then approve and apply within 15 minutes (the plan itself is valid for 30):

```bash
rm ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH
curl -s -X POST "${H[@]}" $API/approve -d "{\"hash\":\"<plan sha256>\"}" | jq .status
curl -s -X POST "${H[@]}" $API/apply    | jq '{status, outputs: (.outputs|keys)}'      # APPLIED
touch ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH
```

The approval is single use; a second approve of the same hash is refused (worth recording).

**RBAC needs the namespace first.** The engine apply creates only AWS resources; the namespace
`cloudsentinel-p-29` is created by Promote, so `project-roles.sh` right after the apply fails with
`namespaces "cloudsentinel-p-29" not found`. Create the namespace with the same object Promote applies
(`backend/services/eksManifests.js`; Promote's own `kubectl apply` then leaves it unchanged), then apply RBAC:

```bash
cat <<'Y' | kubectl --context eks-cloudsentinel apply -f -
apiVersion: v1
kind: Namespace
metadata:
  name: cloudsentinel-p-29
  labels:
    owner: project-29
    managed-by: cloudsentinel
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
Y
k8s/rbac/project-roles.sh cloudsentinel-p-29 | kubectl --context eks-cloudsentinel apply -f -
```

### 5.5 Pipeline with promote

```bash
curl -s -X PUT "${H[@]}" http://localhost:3000/api/infrastructure/29/promote-settings \
  -d '{"promote_target":"eks","promote_approval":"manual"}'          # {"target":"eks","approval":"manual"}
```

Start a run the same way as executions 123 and 124: push a commit to `cloudsentinel-test-python-clean` (the GitHub
webhook starts the pipeline; there is no manual run button). Expected sequence: SAST, Dependency, IaC, Deploy
(Minikube, image scan), DAST, then Promote:

- Infrastructure is already APPLIED, so `manual` does not stop at approval.
- The staging image is re-tagged `cloudsentinel/p-29-app:<commit SHA>` and pushed with `cloudsentinel-dev`.
- Server dry run through Kyverno, `kubectl apply`, rollout, then `GET /health` through port-forward.
- Expected result: `PROMOTED`.

If the result is `SKIPPED` ("cluster not reachable"), your public IP probably changed. Re-run 5.2's plan script and
apply only the `public_access_cidrs` change. If it is `NEEDS_REVIEW` ("run aws login"), sign in again and push again.

Then set promote back: `-d '{"promote_target":"none","promote_approval":"manual"}'`.

## 6. Checks once pods are up

All with `--context eks-cloudsentinel`, written below as `K="kubectl --context eks-cloudsentinel"`. Never print
Secret data (`-o yaml` or `-o json` on a Secret, or `describe` of the ESO-managed Secrets).

| Area | Command | Expect |
|---|---|---|
| Nodes, capacity | `$K get nodes -o wide; $K top nodes` | 2 Ready, private IPs only |
| Pods | `$K -n cloudsentinel-p-29 get deploy,rs,pods,hpa -o wide` | `p29-app` 2/2 Ready on both nodes, image `.../cloudsentinel/p-29-app:<commit>`, HPA 2-4 |
| Pod security | `$K -n cloudsentinel-p-29 get pod -l app=p29-app -o jsonpath='{.items[0].spec.securityContext}'`; `$K get ns cloudsentinel-p-29 --show-labels` | runAsNonRoot, UID 10001; `pod-security.kubernetes.io/enforce=restricted` |
| Kyverno policies | `$K get validatingpolicies` | 7 policies |
| Kyverno reports | `$K -n cloudsentinel-p-29 get policyreports -o wide` | pass only, 0 fail |
| Kyverno enforcement (negative) | `$K -n cloudsentinel-p-29 run root-test --image=nginx:1.27 --dry-run=server` | denied (Pod Security / registry and non-root policies); nothing created |
| RBAC | `for v in "create deployments" "create secrets" "create externalsecrets.external-secrets.io"; do $K auth can-i $v -n cloudsentinel-p-29 --as=system:serviceaccount:cloudsentinel-p-29:cs-deployer; done`; same with `cs-viewer` and `get pods` | deployer: yes, no, no; viewer: get pods yes, create anything no |
| Secrets (Module 9) | `$K get clustersecretstore`; `$K -n cloudsentinel-p-29 get externalsecret,secret`; `aws secretsmanager describe-secret --secret-id cloudsentinel/p-29/app --profile cloudsentinel-dev --query '{Name:Name,Versions:VersionIdsToStages}'` | store Ready. **Project 29 declares no secret env vars, so the manifests contain no ExternalSecret and nothing is injected**; the Secrets Manager secret exists without a value. The runtime-injection and rotation evidence stays the 9102 evidence (`docs/evidence/eks/stage6/12-...`) |
| Grafana | `GRAFANA_PW=$(kubectl --context eks-cloudsentinel -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' \| base64 -d)` in your own shell (do not print it; the copy in `k8s/eks/monitoring-install.sh` has no `--context` and would read minikube), then `$K -n monitoring port-forward svc/kps-grafana 3001:80`, http://localhost:3001, user `admin`. Pods: dashboard "Kubernetes / Compute Resources / Namespace (Pods)" with `var-namespace=cloudsentinel-p-29` | both `p29-app` pods with CPU and memory. Loki `{namespace="cloudsentinel-p-29"}` shows **no data**: the test app writes nothing to stdout or stderr (not even for `/health`), so there is nothing to ship. Alloy does tail the pods (its log shows "tailer running" for both); prove the log path with `{namespace="kyverno"}` |
| Alarm path | CloudWatch alarm `cloudsentinel-unauthorized-api-calls` state OK; SNS subscription confirmed | |
| Service | `$K -n cloudsentinel-p-29 get svc p29-app -o wide` | public NLB: type `LoadBalancer` with an `EXTERNAL-IP` hostname within about 3 min. Internal only: `ClusterIP` |
| Public URL (only with the NLB) | `aws elbv2 describe-load-balancers --profile cloudsentinel-admin --region ap-south-1 --query 'LoadBalancers[].{scheme:Scheme,state:State.Code,type:Type}'`; `curl -s -o /dev/null -w '%{http_code}\n' http://<external hostname>/health` | 1 `internet-facing` `network`, `active`; 200 (DNS can take a few minutes) |
| Internal access (always works) | `$K -n cloudsentinel-p-29 port-forward svc/p29-app 8080:80`, then `curl -s localhost:8080/health` | 200 |
| Engine audit | `tail -n 20 ~/.cloudsentinel/infrastructure/eks-workloads/29/audit.jsonl` | analyze, confirm, plan, approve, apply-start/end, promote-* entries, no secrets |

For evidence, save outputs under `docs/evidence/eks/live-29/` and mask with `sed -E 's/[0-9]{12}/<account-id>/g'`
before writing. Redact the NLB hostname too: it contains a resource ID.

## 7. Destroy (starts at the hard stop at the latest; order matters)

The NLB is not in Terraform state. If it, or its network interfaces and node security-group rules, still exist, the
VPC destroy hangs or fails. Delete it first and wait for it to disappear.

1. **Delete the Service, then the namespace, and wait for the NLB to go:**
   ```bash
   K="kubectl --context eks-cloudsentinel"
   $K -n cloudsentinel-p-29 delete svc p29-app --wait=true
   until [ "$(aws elbv2 describe-load-balancers --profile cloudsentinel-admin --region ap-south-1 --query 'length(LoadBalancers)' --output text)" = 0 ]; do sleep 15; done
   $K delete ns cloudsentinel-p-29 --wait=true
   ```
   With ClusterIP only, the loop ends at once.
2. **Images:** nothing to do. The ECR repository has `force_delete = true`, so the engine destroy removes it with
   the pushed image.
3. **Project 29 through the engine** (UI or API):
   ```bash
   rm ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH
   curl -s -X POST "${H[@]}" $API/destroy-plan | jq '{status, hash: .destroyPlan.hash, n: (.destroyPlan.summary|length)}'   # 5 deletes
   curl -s -X POST "${H[@]}" $API/approve -d '{"hash":"<destroy sha256>","kind":"destroy"}' | jq .status
   curl -s -X POST "${H[@]}" $API/destroy | jq .status                                                                   # DESTROYED
   touch ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH
   ```
   Known bug: `destroy.tfplan` is written read-only, so a **second** destroy-plan fails with "permission denied".
   Only if you must re-plan, first delete the old file:
   `rm -f ~/.cloudsentinel/infrastructure/eks-workloads/29/plan-*/terraform/destroy.tfplan` (the job directory
   from the apply).
4. **Platform:** delete the Kyverno policies first (`$K delete validatingpolicies --all`). Then
   `helm --kube-context eks-cloudsentinel uninstall` alloy, kps and loki (namespace monitoring), external-secrets,
   and kyverno last. Then delete the CRDs and namespaces the charts leave behind.
5. **Shared environment:**
   ```bash
   cd ~/cs-iac/terraform/environments/aws-demo
   AWS_PROFILE=cloudsentinel-admin TF_VAR_alert_email="$(head -1 ~/.config/cloudsentinel/alert-email | tr -d '[:space:]')" \
     terraform destroy -var-file=aws-demo.tfvars -var-file=local.tfvars
   ```
   Before typing `yes`, check the count (about 82 to 85 to destroy) and that only `cloudsentinel` resources are
   listed. If your IP changed, kubectl in steps 1 to 4 fails. In that case apply the targeted CIDR change first
   (as in Stage 7) rather than skipping step 1.
6. Back up the state files (engine and shared) to `/mnt/d/ml-backup/eks-state/`. The engine already backs up its own.
7. Local clean-up: remove `INFRA_APPLY_ENABLED` and the `PROMOTE_*` lines from `backend/.env` and restart the
   backend. Then `kubectl config delete-context eks-cloudsentinel` (optional) and `kubectl config current-context`
   (must print minikube).

## 8. Leftover check (both regions)

```bash
for r in ap-south-1 us-east-1; do P="--profile cloudsentinel-admin --region $r --output text"; echo "== $r"
  echo "EKS $(aws eks list-clusters $P --query 'length(clusters)')"
  echo "ELBv2 $(aws elbv2 describe-load-balancers $P --query 'length(LoadBalancers)')  classic $(aws elb describe-load-balancers $P --query 'length(LoadBalancerDescriptions)')"
  echo "NAT $(aws ec2 describe-nat-gateways $P --filter Name=state,Values=pending,available --query 'length(NatGateways)')  EIP $(aws ec2 describe-addresses $P --query 'length(Addresses)')"
  echo "EC2 $(aws ec2 describe-instances $P --filters Name=instance-state-name,Values=pending,running,stopping,stopped --query 'length(Reservations[].Instances[])')  EBS $(aws ec2 describe-volumes $P --query 'length(Volumes)')  ENI $(aws ec2 describe-network-interfaces $P --query 'length(NetworkInterfaces)')"
  echo "RDS $(aws rds describe-db-instances $P --query 'length(DBInstances)')  ECR $(aws ecr describe-repositories $P --query 'length(repositories)')"
  echo "secrets $(aws secretsmanager list-secrets $P --query 'length(SecretList)')  log groups $(aws logs describe-log-groups $P --query 'length(logGroups)')  alarms $(aws cloudwatch describe-alarms $P --query 'length(MetricAlarms)')"
  echo "VPCs $(aws ec2 describe-vpcs $P --filters Name=is-default,Values=false --query 'Vpcs[].CidrBlock')"
  echo "KMS aliases $(aws kms list-aliases $P --query "length(Aliases[?!starts_with(AliasName,'alias/aws/')])")  SNS $(aws sns list-topics $P --query 'length(Topics)')"
done
aws iam list-open-id-connect-providers --profile cloudsentinel-admin --query 'length(OpenIDConnectProviderList)'
aws iam list-roles --profile cloudsentinel-admin --query "length(Roles[?starts_with(RoleName,'cloudsentinel') || starts_with(RoleName,'eks')])"
aws cloudtrail describe-trails --profile cloudsentinel-admin --region ap-south-1 --query 'length(trailList)'
```

Expect 0 everywhere, except these pre-existing items: the 10.0.0.0/16 VPC (project 13) and its ENIs/flow-log group if
any, the `eks` budget, and the customer-managed IAM policies (`cloudsentinel-dev-*`, `CloudSentinelP13*`). KMS keys
go to "pending deletion" (7-30 days, no charge while pending); check that no alias remains.

## 9. Emergency stop

- Engine: `touch ~/.cloudsentinel/infrastructure/eks-workloads/KILL_SWITCH`. Apply and destroy are refused at once,
  and a running apply is not interrupted.
- Promote: set `promote_target=none` (API, 5.5).
- Public exposure: `kubectl --context eks-cloudsentinel -n cloudsentinel-p-29 patch svc p29-app -p '{"spec":{"type":"ClusterIP"}}'`
  deletes the NLB and keeps the app reachable by port-forward.
- Cost: go straight to section 7. Steps 1 and 5 are the ones that stop the billing (NLB, then cluster, nodes and NAT).
