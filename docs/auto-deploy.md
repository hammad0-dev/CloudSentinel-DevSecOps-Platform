# Auto deploy

A project owner confirms the detected architecture **once**. From then on, every push whose pipeline run passes
every gate is deployed to the shared EKS cluster automatically: CloudSentinel plans, checks, approves, applies,
rolls the image out and gives the app a public load-balancer URL, with no extra clicks. The owner can destroy the
deployment at any time, and it is destroyed automatically when its timer expires. The owner is emailed at each step.

Auto deploy is **on by default** (`AUTO_DEPLOY_ENABLED` unset or `true`). With `AUTO_DEPLOY_ENABLED=false`:
- every `/api/auto-deploy` route answers 404;
- no timer starts and no email is sent;
- the Promote stage and the orchestrator behave as before auto deploy existed;
- the Cloud page panel renders nothing.

Requirement mapping: Module 8 FE-1, FE-3 and FE-5, and Module 11 FE-3. See `docs/traceability.md`.

## What it is built on

- **Existing Promote mode.** Auto deploy is `promote_target=eks` with `promote_approval=auto_after_gates`. It is not a
  parallel mode. Migration 028 sets this for every existing project and makes it the default for new ones.
  - The Promote stage no longer plans and applies by itself for such a project. While the project has no
    infrastructure, the stage ends with:

    | Situation | Promote status | Reason |
    |---|---|---|
    | shared cluster not reachable | `SKIPPED` | `shared EKS environment not running` |
    | architecture never confirmed | `APPROVAL_REQUIRED` | auto deploy: the project owner must confirm the architecture once |
    | architecture confirmed earlier | `SKIPPED` | the infrastructure is created automatically after this run |

    None of these fails the pipeline.
  - Once the infrastructure is applied, every passing run promotes as before (push, Kyverno dry run, apply,
    rollout, health check, rollback on failure).
- **Existing engine.** It uses `services/eksWorkloadEngine.js` unchanged in its rules. Analyze, confirm, plan
  (fmt, Trivy, init, validate, plan, allowlist), the single-use exact-hash approval, apply, the scoped destroy and
  the recovery destroy all keep every gate:
  - `INFRA_APPLY_ENABLED=true`;
  - the kill switch (`INFRA_KILL_SWITCH`, or the `KILL_SWITCH` file) is off;
  - the project is not protected (11, 13, 17);
  - the plan passes the allowlist;
  - the account and region are the approved ones.

  `INFRA_APPLY_ENABLED` and the kill switch stay operator-level. Auto deploy never sets them, and the kill switch
  also stops automatic destroys.
- **Shared environment.** The shared cluster, VPC and platform are brought up by an administrator (runbook
  `docs/eks-live-test-runbook.md`). Auto deploy never creates them. When they are not running, Promote is `SKIPPED`
  with "shared EKS environment not running" (also when the engine plan reports it, with auto deploy off), nothing is
  deployed, and the pipeline status email says so. The pipeline is never failed for that.
- **Manual path.** The manual hash-approval path for administrators (`/api/infrastructure/:id/workload/*`) is
  unchanged. Auto deploy never analyzes over a plan or infrastructure that is managed manually.

## Flow

1. **A pipeline run finishes.** The owner of **every** project gets email (c), the pipeline status: `PASSED`,
   `BLOCKED` (a security gate stopped it) or `FAILED`, the result of every stage including Promote, the reason, and
   the report link. Then, for an auto-mode project whose run passed every gate and that has no open deployment:
   - **never confirmed:** email (a), "confirm your architecture", with the detected architecture, the estimated
     cost per hour, the auto-destroy time and a confirm link;
   - **confirmed earlier, same architecture:** the deployment starts automatically (step 3). The same checks as a
     confirmation apply (step 2), plus "the shared cluster is reachable". If one fails, nothing is deployed and
     email (c) says why ("not deployed: …");
   - **confirmed earlier, architecture changed** (tiers, components or database): email (a) again, saying what it
     was. Nothing is deployed until the owner confirms.
2. **The owner confirms**, with "Confirm architecture and deploy" on the Cloud page or with the link. The confirmation
   is stored per project (`auto_deploy_confirmations`). It is accepted only if all of these hold:
   - The project's **latest** run is `COMPLETED` with every required stage: SAST, Dependency, IaC, Deploy (including
     the image scan) and DAST, plus Active DAST when it is enabled. An older passing run does not count.
   - The project uses `eks` / `auto_after_gates`.
   - The operator gate is open.
   - `INFRA_MAX_HOURLY_COST` is valid.
   - The limits allow it: one open deployment per project, `AUTO_DEPLOY_MAX_ACTIVE` in total (default 1) and
     `AUTO_DEPLOY_MAX_PER_USER` (default 1). These are checked atomically under an advisory lock.
3. **CloudSentinel deploys:**
   1. Engine analyze, then confirm, then plan.
   2. The cost estimate of the planned resources is checked against `INFRA_MAX_HOURLY_COST`.
   3. An `auto-approve` entry is written to the project's `audit.jsonl` with the exact plan hash, the reason "owner
      confirmed architecture + gates passed", the run ID and the estimate. `auto-confirm` records `via`:
      `cloud-page`, `email-link` or `standing-confirmation`.
   4. The engine approves that hash on the owner's behalf.
   5. Email (b), "deployment started", is sent with a destroy link and the auto-destroy time.
   6. The engine applies the plan. The deployment becomes `ACTIVE`.
   7. The image of the latest passing run is promoted if it is still present in the local Docker. Otherwise the next
      passing run promotes it.
   8. **Live URL.** After a successful Promote, CloudSentinel reads the project's LoadBalancer Service
      (`kubectl get service` in `cloudsentinel-p-<id>`, read only) until it has an address, at most
      `AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS` (default 600). It stores `http://<host>[:port]` in
      `auto_deployments.live_url`, returns it from the status API (the Cloud page shows it) and sends the
      "deployment ready" email with the URL, once per deployment. Later pushes to the running deployment are
      rolled out by the Promote stage; the URL is checked again after each successful Promote.
4. **The timer runs.** `INFRA_AUTO_DESTROY_HOURS` (default 8) is counted from confirmation and stored in
   `auto_deployments.expires_at`.
   - The owner gets a warning email 30 minutes before.
   - At expiry the deployment is destroyed. The confirmation stays, so the next passing push deploys again.
   - The sweep runs at backend start and then every `AUTO_DEPLOY_SWEEP_SECONDS` (default 60), so the timers survive
     restarts.
5. **Destroy.** The owner (own project only), an administrator (any project) or the timer can destroy. The steps are:
   1. Delete every Service in `cloudsentinel-p-<id>` and wait until it is gone. The AWS load-balancer cleanup
      finalizer keeps a LoadBalancer Service until its load balancer is deleted.
   2. Check that no Service is left.
   3. Delete the namespace.
   4. Run the engine destroy plan, approve its exact hash, then destroy.

   After a destroy the owner gets email (d). Destroy is idempotent: nothing left means `DESTROYED` with no action,
   concurrent requests join one run, and a destroy interrupted by a restart is finished by the next sweep. If a
   destroy fails, both the owner and the administrator are emailed.
6. **Apply failure.** The engine's existing recovery destroy runs automatically. It removes only resources that are
   in the saved state and in the approved plan. The owner is emailed. If the recovery fails too, the deployment
   stays `DESTROY_FAILED` and the administrator is emailed.
7. **Idle environment.** If the shared environment is reachable and has had no open project deployment for 2 hours,
   `ADMIN_EMAIL` gets email (e), a cost warning.

Deployment statuses (`auto_deployments.status`): `DEPLOYING`, `ACTIVE`, `DESTROYING`, `DESTROY_FAILED`
(resources may exist), and the terminal `DESTROYED` and `REFUSED` (nothing applied).

**Stopping automatic deployments** for a project: set its Promote approval to `manual` or its target to `none`
(`PUT /api/infrastructure/:id/promote-settings`). For everyone: `AUTO_DEPLOY_ENABLED=false`, or the kill switch.

## Shared environment (Option A)

When a confirmed project passes every gate and the shared EKS environment (`terraform/environments/aws-demo` plus the
platform and monitoring charts) is not running, CloudSentinel creates it first and then deploys the project
(`services/autoDeploy/sharedEnv.js`).

| Step | What happens |
|---|---|
| cost cap | the shared environment's hourly cost (`SHARED_ENV_HOURLY_COST`, default 0.53) must be within `INFRA_MAX_HOURLY_COST`; while it runs because of auto deploy it is added to every project estimate |
| preflight | every `-var-file` exists (`local.tfvars` missing: "run `scripts/init-local-tfvars.sh`"); the admin profile is signed in (`aws sts get-caller-identity`); for a fresh creation, `aws eks describe-cluster` tells "cluster does not exist" (create it) from "exists but unreachable" (never create, see below). Nothing is created, emailed as "creating" or recorded as a phase before this passes |
| plan | `terraform init`, `validate`, `plan -out shared.tfplan`, `show -json` |
| checks | the Trivy IaC gate (`trivy config --severity HIGH,CRITICAL --skip-dirs '.terraform/modules/*/examples' --exit-code 1 .`, see `docs/eks-cost-gate.md` "Trivy gate"), then the plan policy: create only (any delete or replace is refused); exactly the 44 resource types of the shared stack (the 43 of the 2026-11-23 evidence plan plus `aws_cloudwatch_query_definition`), nothing else; every known name contains `cloudsentinel`; at most 150 changes |
| apply | exactly the checked plan file (SHA-256 compared), inside the kill-switch lease |
| platform | kubeconfig context `PROMOTE_KUBE_CONTEXT` (the default context is switched back to minikube), `k8s/eks/platform-install.sh`, `k8s/eks/monitoring-install.sh` |
| wait | until the cluster API answers |

- **Names in destroy plans.** A destroy plan knows the names that the community modules generate from a fixed prefix
  (`vpc-flow-log-role-…`, `vpc-flow-log-to-cloudwatch-…`, `default-eks-node-group-…`, the launch template `default-…`)
  and the VPC's built-in security group `default`. Each is accepted only at its own module address and in its exact
  generated shape; every other name must contain `cloudsentinel`. Without this the automatic shared destroy was
  refused by its own name rule.

- **Lock.** Creation is serialized: two deployments that need it at once create it once, and the second reuses it.
  The lock works within one backend process, which is how CloudSentinel runs.
- **Reuse.** A running environment is reused. One that CloudSentinel did not create (`EXTERNAL`, for example from the
  runbook) is never destroyed by it.
- **Resumable.** The state is kept in `<engine root>/shared-env/state.json`. A failed step is recorded with its phase,
  and the next deployment continues from there. A failed apply plans again: Terraform plans only what is still
  missing, and the plan must still be create-only. A backend restart during the creation marks it failed at its
  phase, and the interrupted deployment (`shared_env = creating`) is resumed by the next sweep.
- **Status.** The project status API returns `sharedEnvironment.status` (creating / running / not running /
  destroying / failed) and `deployment.sharedEnv`. The Cloud page shows "Shared environment: creating ...". The
  emails say it too: the pipeline status email, a "shared environment: creating" email, and the started email
  (shared environment created or running, plus its cost).
- **TTL.** An environment created here is destroyed by the sweep once no project deployment has been open for
  `AUTO_DEPLOY_SHARED_IDLE_MINUTES` (default 30), and at the latest at its expiry (the latest deployment expiry plus
  the idle time). The destroy plan must be delete-only and runs inside the lease. Project load balancers are already
  gone by then, because project destroys remove the Services first.
- **Failures** of creation or destroy are emailed to the administrator ("shared EKS environment: action needed"). The
  deployment is refused with the reason, and nothing of the project is applied.
- **Problems only an operator can fix** get their own administrator email (`actionNeeded`, at most one per problem
  per hour) with what to do, and the owner gets "deployment was not started" with the same reason:

  | Code | Subject | Cause and what to do |
  |---|---|---|
  | `AWS_LOGIN_EXPIRED` | AWS sign-in needed | a profile's `aws login` session expired: run the `aws login --profile <name>` command in the message |
  | `AWS_LOGIN_UNCHECKED` | AWS sign-in could not be checked | `sts get-caller-identity` failed for another reason (network, AWS CLI) |
  | `SHARED_ENV_UNREACHABLE` | shared EKS cluster unreachable (public IP changed?) | see "Cluster unreachable" |
  | `SHARED_ENV_BUSY` | shared EKS cluster busy | the cluster is `CREATING`, `DELETING` or `UPDATING`; retry later |
  | `SHARED_ENV_UNCHECKED` | shared EKS cluster could not be checked | `describe-cluster` failed for another reason |
  | `LOCAL_TFVARS_MISSING` | local.tfvars missing | run `scripts/init-local-tfvars.sh` |

  The shared state keeps the latest one as `problem` (`sharedEnvironment.problem` in the status API) until the next
  attempt succeeds. Its status and phase are not changed, so an unfinished creation still resumes from its phase.

### Cluster unreachable

The EKS API accepts only `api_public_cidrs` (your public IP as a /32, in the gitignored `local.tfvars`). When
CloudSentinel cannot reach the API, it asks AWS whether the cluster exists (`aws eks describe-cluster`, admin profile):

- **does not exist:** it is created as above;
- **exists and is `ACTIVE`:** your public IP has almost certainly changed. Nothing is created (a second cluster would
  fail on the same names anyway). The deployment is refused with "the shared EKS cluster exists but its API does not
  answer from this machine: your public IP has probably changed. Refresh api_public_cidrs ...", and the administrator
  gets the "shared EKS cluster unreachable" email;
- **exists in another state:** refused as `SHARED_ENV_BUSY`.

To fix it by hand (the automatic flow only creates, it never updates the cluster):
```
scripts/init-local-tfvars.sh --force
cd terraform/environments/aws-demo
AWS_PROFILE=cloudsentinel-admin terraform plan -var-file=aws-demo.tfvars -var-file=local.tfvars -out=cidr.tfplan
#   expect exactly 1 to change (module.eks.aws_eks_cluster.this[0], endpoint_public_access_cidrs), 0 to add or destroy
AWS_PROFILE=cloudsentinel-admin terraform apply cidr.tfplan
```
Then push again, or press Confirm on the Cloud page.

### AWS sign-in

`aws login` sessions are short-lived. Before every step that needs AWS, CloudSentinel runs
`aws sts get-caller-identity --profile <p>` for each profile that step uses (`services/autoDeploy/awsLogin.js`; the
command prints only the length of the ARN, and the identity is never read or logged):

| Step | Profiles checked |
|---|---|
| shared environment create or destroy | `SHARED_ENV_AWS_PROFILE` (default `cloudsentinel-admin`) |
| project deployment | the shared profile (EKS kubectl authenticates as the cluster creator), `INFRA_AWS_PROFILE` (default `cloudsentinel-dev`), `PROMOTE_AWS_PROFILE` |
| project destroy | the shared profile and `INFRA_AWS_PROFILE` |

- An expired sign-in fails fast with "AWS sign-in needed: sign in again with aws login --profile <name>, then retry;
  nothing was changed". The same text appears in the status API (`deployment.error`, `sharedEnvironment.problem`), on
  the Cloud and CI/CD pages, and in the emails, instead of Terraform's `ExpiredToken` output.
- If a session expires **during** a step, the runner maps the Terraform / AWS CLI error to the same message
  (code `AWS_LOGIN_EXPIRED`). The phase is recorded, so the next attempt continues from there; a failed apply plans
  and checks again.
- **Resume.** After signing in, push again or press Confirm on the Cloud page: the creation continues from the step
  that failed (platform and wait continue in place; plan, checks and apply plan again). A due destroy (project or
  shared) that stopped on a sign-in stays pending (`DESTROYING` / shared `FAILED` at `destroy`) and is retried by the
  timer every `AUTO_DEPLOY_SWEEP_SECONDS` once the sign-in works; nothing was touched before the check, and destroy
  plans are delete-only.
- `AUTO_DEPLOY_CHECK_LOGIN=false` skips the checks (for a machine with long-lived credentials).

### Progress on the Cloud and CI/CD pages

The status API returns `progress: { steps: [{ key, label, state }], current, failed, detail }`, and both pages show
it as a list with the current step marked (`frontend/src/components/DeployProgress.jsx`):

Plan → Checks (Trivy, plan policy, cost cap) → Apply → Platform install (platform charts and waiting for the cluster
API) → Deploy the app (project plan, apply, Promote) → Waiting for load balancer.

A step is `done`, `current`, `failed`, `pending` or `skipped` (the four shared-environment steps are skipped when it
was already running). A failed step shows the reason.
- **Settings.**
  - `AUTO_DEPLOY_CREATE_SHARED`: default on; `false` keeps the old behaviour, Promote SKIPPED "shared EKS
    environment not running".
  - `SHARED_ENV_TF_DIR`: default the repository's `terraform/environments/aws-demo`.
  - `SHARED_ENV_VAR_FILES`: default `aws-demo.tfvars,local.tfvars`.
  - `SHARED_ENV_AWS_PROFILE`: default `cloudsentinel-admin`.
  - `SHARED_ENV_ALERT_EMAIL_FILE`: read into `TF_VAR_alert_email`, never logged.
  - `AUTO_DEPLOY_CHECK_LOGIN`: default on (see "AWS sign-in").
  - `EKS_CLUSTER_NAME`: default `cloudsentinel-eks` (`describe-cluster`, `update-kubeconfig`).

## Kill switch and INFRA_APPLY_ENABLED

The resting state is "kill-switch file present". At startup, with auto deploy on, the backend creates
`<engine root>/KILL_SWITCH` if it is missing. The automatic flow opens the gate **only around its own apply or
destroy** (`services/applyLease.js`), for project and shared-environment applies and destroys:

1. It writes the journal `KILL_SWITCH.lease`. While the journal exists, every apply or destroy outside this lease is
   refused, so a manual request that runs at the same time gets no open gate.
2. It removes `KILL_SWITCH`.
3. It runs the apply or destroy in an AsyncLocalStorage scope, inside which `INFRA_APPLY_ENABLED` counts as true.
   **It is never written to `process.env`**, so nothing outside the scope is enabled, and nothing is enabled after a
   crash.
4. `finally` (success, error or throw): it writes `KILL_SWITCH` again, then deletes the journal.

After a crash or kill between 1 and 4, the journal keeps everything refused. At startup, `recoverAtStartup()` (from
`server.js`, even when auto deploy is off) restores `KILL_SWITCH` and removes the journal.

These are never lifted:
- `INFRA_KILL_SWITCH=on`, the operator hard stop. The Cloud page then shows "disabled by the operator".
- `AUTO_DEPLOY_MANAGE_GATES=false`. The operator then opens the gates by hand, as before.

Leases are serialized. Manual applies through the Workload panel still need `INFRA_APPLY_ENABLED=true`, and the file
removed by hand, as in the runbook.

## Live URL and health

After Promote succeeds, the backend waits for the LoadBalancer Service's hostname (up to
`AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS`), stores it, and checks `GET <url><PROMOTE_HEALTH_PATH>`: 5 s timeout, 2xx/3xx
counts as healthy. It never prints an empty value:

| `deployment.liveUrlStatus` | `deployment.liveUrl` | `deployment.health` |
|---|---|---|
| `pending` (ACTIVE, no address yet) | `null` | `{status: "pending", detail: "waiting for the load balancer address"}` |
| `ready` | `http://host[:port]` | `{status: "healthy" \| "unhealthy", detail: "HTTP 200", checkedAt}` |

The "deployment ready" email has the URL and the health line ("healthy" or "not healthy yet"). A deployment that is
still pending is watched again by every sweep. Migration 029 adds `auto_deployments.shared_env`, `health_status`,
`health_checked_at` and `health_detail`.

## Cluster data for the Kubernetes, Secrets and Monitoring pages

| Route (owner only; another user's project answers 404) | EKS project | Other projects |
|---|---|---|
| `GET /api/cluster/projects/:id/kubernetes` | deployments, pods, services, status of `cloudsentinel-p-<id>`; Kyverno `ValidatingPolicy` list, PolicyReport results and compliance score | Minikube inventory and policies (existing readers) |
| `GET /api/cluster/projects/:id/secrets` | Secret **metadata** (name, type, keys count, age, last change, source), ExternalSecret sync (refresh interval, last sync, Ready), rotation and expiry status from `secret_policies`. Values are never read: the metadata-only go-template of `secretsInventory.js` | Minikube secrets inventory |
| `GET /api/cluster/projects/:id/monitoring` | app events (namespace), cluster events (nodes), metrics-server node and pod usage, Prometheus alerts for the namespace, cluster alerts (names only), CloudSentinel alerts of the project, Loki selector | Minikube events and usage, CloudSentinel alerts |

A project counts as "on EKS" when `promote_target=eks`, `PROMOTE_KUBE_CONTEXT` is set, and it has an ACTIVE automatic
deployment or a successful Promote. Every EKS read:
- is `kubectl get` only, with the explicit `--context`;
- stays inside the project namespace, after checking its labels `owner=project-<id>` and `managed-by=cloudsentinel`;
- uses `get --raw` only for the metrics API and the Prometheus alerts API (`EKS_PROMETHEUS_SERVICE`, default
  `kps-kube-prometheus-stack-prometheus`).

## Logs (stdout for Loki)

Grafana Alloy tails every pod's stdout and stderr in `cloudsentinel-p-*` namespaces. To make sure there is a stream:
- generated Node.js images preload `/opt/cloudsentinel/stdout-log.cjs` (`NODE_OPTIONS=--require=...`). It writes one
  JSON line at start and one per HTTP request: method, path **without the query string**, status and duration.
  `npm start` is also a Node process, so the start line appears twice;
- generated Python images run with `PYTHONUNBUFFERED=1`;
- every Minikube and EKS Deployment sets `PYTHONUNBUFFERED=1` and
  `GUNICORN_CMD_ARGS="--access-logfile - --error-logfile -"`, so a repository's own Python image also logs at once.
  A repository's own Node.js image is not changed; its logs reach Loki if the app writes to stdout or stderr.

## Emails

Every email goes to the **project owner's account email** (`users.email`); the administrator only gets the failure
and idle notices.

| Email | When |
|---|---|
| (a) confirm the architecture | a passing run, never confirmed or architecture changed |
| (b) deployment started | the plan is approved; includes the destroy link and "destroy at any time" |
| (c) pipeline status | every run: PASSED / BLOCKED / FAILED, stage results, reason, deployment line, live URL, report link |
| deployment ready | the app is rolled out; includes the live load-balancer URL |
| TTL warning | 30 minutes before the auto-destroy |
| (d) destroyed | after every destroy (owner, admin, timer, recovery) |
| deployment waiting | the owner confirmed (Cloud page or link) while the shared EKS environment is not running; once per commit and architecture |
| not started / failed / destroy failed | refusals (cost cap, shared environment, ...), apply failure, destroy failure (also to the admin) |
| (e) idle environment | admin only |

- **Transport.** `services/autoDeploy/mailer.js` uses `nodemailer` with the `SMTP_*` settings (the same as
  `routes/auth.js`). Only while those are unset or placeholders, each email is written as an `.eml` file (mode 600)
  to `EMAIL_OUTBOX_DIR`, by default `~/.cloudsentinel/mail-outbox`. The backend logs a warning at startup when
  SMTP is not configured.
- **Test the SMTP settings:** `cd backend && npm run mail:test -- you@example.org`. It sends one test email and
  prints `OK: …` or `ERROR: …`, never the user name or password (they are cut out of error texts, which are also
  redacted). Without working SMTP settings it sends nothing and says so.
- **Format.** Every email has plain text and HTML. Times are shown in UTC and Asia/Karachi.
- **Redaction.** Every email is redacted before sending. Removed: AWS account IDs, ARNs, `*.amazonaws.com` hostnames
  (EKS endpoints, ECR registries, other load balancers), access keys, JWTs and `key=value` secrets. The one exception
  is the project's own live URL in the ready and status emails: it must be `http://host[:port]` and must not contain
  the account ID (`PROMOTE_AWS_ACCOUNT`), otherwise it is dropped. Templates only take project name, architecture,
  stage names, statuses, times and links. GitHub tokens and other project fields are never passed.
- **Dedupe.** One email per event per recipient. Keys: `pipeline:<run>`, `confirm:<project>:<commit>:<architecture>`,
  `started:<deployment>`, `ready:<deployment>`, `waiting:<project>:<commit>:<architecture>`, `ttl-warning:<deployment>`, and so on.
- **Rate limit.** At most `EMAIL_RATE_PER_HOUR` (default 20) per recipient. Addresses are stored only as SHA-256.

## Links

| Property | Value |
|---|---|
| Base URL | `PUBLIC_APP_URL` (falls back to `FRONTEND_URL`); a startup warning is logged while it is localhost |
| Token form | `ad1.<id>.<nonce>.<HMAC-SHA256>`, keyed by HKDF of `AUTO_DEPLOY_LINK_SECRET` (else `JWT_SECRET`) |
| Bound to | the user, the project, the action, and a binding: the analysed commit and architecture for confirm, the applied plan hash for destroy. If the binding changed, the link is refused and not consumed |
| Expiry | 24 hours |
| Use | once; only SHA-256(token) is stored and it is marked used atomically |
| Session | needs a signed-in session of the same user |

The link opens `/cloud?project=<id>&link=<token>`. The panel reads it, removes it from the address bar and only
describes the action (`POST /links/describe`, which never acts). The action runs after the owner presses the button
(`POST /links/use`). Tokens travel in POST bodies, never in API URLs that the request log records.

The Cloud page selects the link's project (`?project=<id>`, then the project returned by describe) so it shows behind
the dialog. After the button is pressed the dialog stays open with only a Close button and shows either
**Deployment started** or the refusal in red. Every refusal answers `{ error, code? }`; the page maps the codes (and,
without a code, the message) to plain text and shows any other message as the server wrote it:

| `code` | HTTP | Cause | Shown |
|---|---|---|---|
| `SHARED_ENV_DOWN` | 409 | the shared EKS environment is not reachable | not running; the deployment waits; one email |
| `RUN_NOT_ELIGIBLE` | 409 | the latest run did not pass every gate, or the project is not in auto mode | latest run not eligible |
| `LINK_UNUSABLE` | 410 / 409 | the link was used, expired, or no longer matches | link already used or expired |
| `COST_CAP` | 409 | `INFRA_MAX_HOURLY_COST` is invalid | refused by the cost cap |
| `NOT_OWNER` | 403 / 404 | another user's link or project | only the owner can use it |

**Shared environment not running at confirm time.** `confirm()` now checks that the shared cluster is reachable
(`kubectl` read only) after the gates and limits and before anything is confirmed in the engine, planned or applied.
If it is not: nothing is deployed, the link is **not** used up, the architecture confirmation is stored (so the next
push that passes every gate deploys automatically once the environment runs), audit `auto-waiting` is written, and
the owner gets the "deployment waiting" email once. The answer is 409 `SHARED_ENV_DOWN`.

## API

All routes need a signed-in user, and all answer 404 when `AUTO_DEPLOY_ENABLED=false`.

| Route | Who | Does |
|---|---|---|
| `GET /api/auto-deploy/:projectId/status` | owner, admin | latest run gate result, operator readiness, cost cap, standing confirmation, deployment, timer and `deployment.liveUrl` |
| `POST /api/auto-deploy/:projectId/confirm` | owner | confirm the architecture (stored for later runs) and start the deployment |
| `POST /api/auto-deploy/:projectId/destroy` | owner (own project), admin (any) | destroy the deployment; another user's project answers 404 and nothing is destroyed |
| `POST /api/auto-deploy/links/describe` | the link's user | what the link would do |
| `POST /api/auto-deploy/links/use` | the link's user | perform it |

Administrators are the users whose email is listed in `ADMIN_EMAIL`. There is no route for the shared cluster or
platform. The Kubernetes side addresses only `cloudsentinel-p-<id>` (built from the numeric project ID) with the
explicit `--context`.

## Cost estimate

`services/autoDeploy/cost.js` uses a deliberately pessimistic table of ap-south-1 list prices, rounded up:

| Resource | USD per hour |
|---|---|
| ECR repository | 0.001 |
| Log group | 0.002 |
| Secret | 0.001 |
| IAM | 0 |
| `db.t3.micro` RDS with 20 GB | 0.04 |
| Network load balancer per public component | 0.03 |

The estimate covers project resources only: the shared cluster, nodes and NAT belong to the administrator. A planned
type that is not in the table makes the estimate unknown, and an unknown estimate is refused. The cap
`INFRA_MAX_HOURLY_COST` defaults to 2.00 when unset; an invalid value (not a number, 0 or less, over 100) refuses
every automatic deployment.

## Setup

1. **Back up the database**, then run the migrations:
   ```
   pg_dump -Fc -d cloudsentinel -f cloudsentinel-before-028.dump
   cd backend && npm run migrate:auto-deploy -- --backed-up
   ```
   This applies 027 (tables), 028 and 029 (`shared_env` and health columns). Without `--backed-up` it prints the reminder and does nothing. 028 is
   idempotent and:
   - saves every project's current `promote_target` / `promote_approval` in `projects_promote_before_028`, on the
     first run only;
   - sets all projects to `eks` / `auto_after_gates` and makes that the column default;
   - adds `auto_deploy_confirmations` and `auto_deployments.live_url`.

   To revert the project settings:
   ```sql
   UPDATE projects p SET promote_target=b.promote_target, promote_approval=b.promote_approval
     FROM projects_promote_before_028 b WHERE b.project_id=p.id;
   ALTER TABLE projects ALTER COLUMN promote_target SET DEFAULT 'none';
   ALTER TABLE projects ALTER COLUMN promote_approval SET DEFAULT 'manual';
   ```
2. Set in `backend/.env` (see `.env.example`):
   - `PUBLIC_APP_URL`: the address users open CloudSentinel at;
   - SMTP: `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`; then run
     `npm run mail:test -- you@example.org`;
   - `ADMIN_EMAIL`;
   - optional: `AUTO_DEPLOY_ENABLED` (default `true`), `INFRA_MAX_HOURLY_COST` (default 2.00),
     `INFRA_AUTO_DESTROY_HOURS` (default 8), `AUTO_DEPLOY_MAX_ACTIVE`, `AUTO_DEPLOY_MAX_PER_USER`,
     `AUTO_DEPLOY_SWEEP_SECONDS`, `AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS`, `EMAIL_RATE_PER_HOUR`, `EMAIL_OUTBOX_DIR`,
     `AUTO_DEPLOY_LINK_SECRET`, `AUTO_DEPLOY_CREATE_SHARED`, `AUTO_DEPLOY_MANAGE_GATES`, `AUTO_DEPLOY_SHARED_IDLE_MINUTES`,
     `SHARED_ENV_*` (see "Shared environment"), `PROMOTE_HEALTH_PATH`, `EKS_PROMETHEUS_SERVICE`.
3. Create `terraform/environments/aws-demo/local.tfvars` with `scripts/init-local-tfvars.sh` (your public IP as the only
   address the EKS API accepts; `--force` refreshes it). Without it the automatic creation is refused with that
   instruction.
4. `PROMOTE_*` (runbook section 4) must be set for a live session. With managed gates (the default), the automatic flow
   opens the kill switch and `INFRA_APPLY_ENABLED` only for its own applies (see "Kill switch"). With
   `AUTO_DEPLOY_MANAGE_GATES=false`, the operator opens them by hand as before.

## Tests

All tests use mocked Terraform, kube and mail transport, and an in-memory store. No AWS, Docker, cluster or SMTP is
used.

| Test file | Covers |
|---|---|
| `backend/test/auto-deploy-default.test.js` | every email type reaches the owner; pipeline status passed / blocked / failed; confirm once then automatic deploy; changed architecture asks again; gates, kill switch, cost cap, limits and a down shared environment still stop it; live URL stored, returned, emailed, validated, waited for; Promote `SKIPPED` when the shared environment is down; redaction keeps only the live URL; `PUBLIC_APP_URL` warning; `mail:test`; migration 028 |
| `backend/test/auto-deploy-email.test.js` | configuration and defaults, redaction, dedupe, rate limit, file transport, both time zones, every template |
| `backend/test/auto-deploy-links.test.js` | single use, expiry, another user, tampering, binding mismatch |
| `backend/test/auto-deploy-confirm.test.js` | the happy path, the gates, an older passing run, settings, operator gate, cost cap, the shared environment missing, the image missing, the confirm link, the Promote hook |
| `backend/test/auto-deploy-guardrails.test.js` | the warning and the timer, re-arm after restart, idempotent destroy, failure emails, the kill switch, recovery destroy, limits, the idle-environment email |
| `backend/test/auto-deploy-routes.test.js` | the real HTTP routes: an owner cannot destroy another user's project, admin destroy, the shared cluster cannot be destroyed, the destroy link, flag off; confirm link refusal codes (shared environment down with one waiting email and the link still usable, not eligible, used link, cost cap, not the owner) |
| `backend/test/auto-deploy-lifecycle.test.js` | the full state machine with every email checked for secrets, flag off and on (default) through `runForPipeline` |
| `backend/test/eks-workload.test.js` | a destroy re-plan replaces the read-only previous plan, and an old approval never applies |
| `backend/test/apply-lease.test.js` | the kill switch is lifted only inside the lease; concurrent requests stay refused; restored on error and after a crash (startup); `INFRA_APPLY_ENABLED` never written; hard stop never lifted; leases serialized |
| `backend/test/shared-env.test.js` | plan policy, create (plan, apply inside the lease, platform, wait), reuse, EXTERNAL never destroyed, lock, cost cap, policy refusal, resume after failed platform or apply, restart, idle destroy, refused destroy plan |
| `backend/test/shared-env-safety.test.js` | the plan policy against the real aws-demo resource set (fixture `backend/test/fixtures/shared-plan-aws-demo.json`, types and counts checked against the 2026-11-23 evidence plan) for create and destroy; an unknown type, a delete or replace and a non-cloudsentinel name refused; literal names in `main.tf` / `security.tf`; Trivy arguments and the two reviewed ignores; `security.tf` fixes; `local.tfvars` missing; `describe-cluster` results; sign-in errors mapped to "aws login --profile"; cluster unreachable vs. missing; resume after an expired sign-in (before and during a step); shared and project destroys retried after a sign-in; the progress list; `cloudtrail:LookupEvents` in the dev policy |
| `backend/test/auto-deploy-shared.test.js` | Option A end to end ("creating" in the API and emails), the kill switch around the project and shared applies and destroys, apply failure, hard stop, crash recovery, cost cap with the shared cost, partial failure and resume, restart, live URL pending, then healthy or unhealthy, idle destroy |
| `backend/test/cluster-data.test.js` | EKS vs Minikube choice; the three pages' data; namespace ownership; Secret metadata only; alerts of other namespaces excluded; read-only reader; every new route: 401 without a session, 404 for another user's project |
| `backend/test/stdout-logging.test.js` | the Node.js request logger (exact content, JSON lines, no query string), manifests' env, and the real image logging to stdout when Docker and `node:22-alpine` are available |
| `frontend/src/utils/autoDeploy.test.js` | the countdown, both time zones, link parsing, live URL validation, refusal text for every code and message, `?project=` parsing |
| `frontend/tests/deploy-progress-render.test.cjs`, `frontend/test/redesign.spec.js` | the progress list on the Cloud and CI/CD pages: every step, the current one marked, a failed step with its reason |
| `frontend/tests/auto-deploy-link-render.test.cjs` | the link dialog: before use, each refusal in red with Close only, "Deployment started", project 29 loaded behind it (`cd frontend && node --test tests/*.cjs`) |

## Limits and notes

- **Restarts.** Deployments are tracked in the database. A deployment interrupted by a restart is handled by the next
  sweep:
  - `DEPLOYING` with the engine `APPLIED` becomes `ACTIVE`;
  - `NEEDS_OPERATOR_REVIEW` gets the recovery destroy;
  - if nothing was applied, it becomes `REFUSED`;
  - if it was waiting for the shared environment (`shared_env = creating`), the deployment is resumed.
- **Live URL scheme.** The network load balancer forwards TCP; there is no TLS certificate, so the URL is `http://`.
  A new load balancer's DNS name can take a few minutes to resolve.
- **Signing in from a link.** The frontend sends unauthenticated users to `/login` and does not bring them back to the
  link afterwards. After signing in, the owner opens the link again.
- **Engine fix.** A re-planned destroy used to fail with "permission denied" on the read-only `destroy.tfplan`. The
  engine now removes the old file before re-planning. An approval of the old hash can never be used for the new plan,
  which is tested.
- **Not verified live.** The shared-environment runner (`sharedRunner`), including the new `describe-cluster`,
  `sts get-caller-identity` and the mapping of real `ExpiredToken` texts, runs the real terraform, AWS CLI and
  scripts. It is only exercised with a mocked runner, because no AWS call or apply is allowed in tests. The same goes
  for the EKS cluster reads, the health probe against a real load balancer, and Alloy/Loki picking up the new log
  lines.
