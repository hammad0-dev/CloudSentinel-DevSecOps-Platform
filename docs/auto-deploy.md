# Auto deploy

A project owner confirms the detected architecture once. CloudSentinel then plans, checks, approves, applies
and promotes the deployment automatically. The owner can destroy the deployment at any time, and it is destroyed
automatically when its timer expires. An email is sent at each step.

Everything is behind `AUTO_DEPLOY_ENABLED` (default `false`). With the flag off:
- every `/api/auto-deploy` route answers 404;
- no timer starts and no email is sent;
- the Promote stage and the orchestrator behave exactly as on `master`;
- the Cloud page panel renders nothing.

Requirement mapping: Module 8 FE-1, FE-3 and FE-5, and Module 11 FE-3. See `docs/traceability.md`.

## What it is built on

- **Existing Promote mode.** Auto deploy is `promote_target=eks` with `promote_approval=auto_after_gates`. It is not a
  parallel mode.
  - With the flag on, the Promote stage no longer plans and applies by itself for such a project. While the project
    has no infrastructure, the stage ends `APPROVAL_REQUIRED` with "auto deploy: the project owner must confirm the
    architecture".
  - Once the infrastructure is applied, every passing run promotes as before.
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
  `docs/eks-live-test-runbook.md`). Auto deploy never creates them. When they are not running, the owner sees
  "The shared EKS environment is not running; create it first", not "Terraform plan failed".
- **Manual path.** The manual hash-approval path for administrators (`/api/infrastructure/:id/workload/*`) is
  unchanged.

## Flow

1. **A pipeline run finishes.** For an auto-mode project, the owner gets email (c), the status of the run. If the
   run passed every gate and nothing is deployed, the owner also gets email (a), "confirm your architecture". It
   shows:
   - the detected architecture;
   - the estimated cost per hour;
   - the auto-destroy time;
   - a confirm link.
2. **The owner confirms**, with "Confirm architecture and deploy" on the Cloud page or with the link. Confirmation is
   accepted only if all of these hold:
   - The project's **latest** run is `COMPLETED` with every required stage: SAST, Dependency, IaC, Deploy (including
     the image scan) and DAST, plus Active DAST when it is enabled. An older passing run does not count.
     Otherwise the owner gets "Cannot confirm: the latest pipeline run (#N) …".
   - The project uses `eks` / `auto_after_gates`.
   - The operator gate is open.
   - `INFRA_MAX_HOURLY_COST` is set.
   - The limits allow it: one open deployment per project, `AUTO_DEPLOY_MAX_ACTIVE` in total (default 1) and
     `AUTO_DEPLOY_MAX_PER_USER` (default 1). These are checked atomically under an advisory lock.
3. **CloudSentinel deploys:**
   1. Engine analyze, then confirm, then plan.
   2. The cost estimate of the planned resources is checked against `INFRA_MAX_HOURLY_COST`.
   3. An `auto-approve` entry is written to the project's `audit.jsonl` with the exact plan hash, the reason "owner
      confirmed architecture + gates passed", the run ID and the estimate.
   4. The engine approves that hash on the owner's behalf.
   5. Email (b), "deployment started", is sent with a destroy link.
   6. The engine applies the plan.
   7. The deployment becomes `ACTIVE`.
   8. The image of the latest passing run is promoted if it is still present in the local Docker. Otherwise the next
      passing run promotes it.
4. **The timer runs.** `INFRA_AUTO_DESTROY_HOURS` (default 4) is counted from confirmation and stored in
   `auto_deployments.expires_at`.
   - The owner gets a warning email 30 minutes before.
   - At expiry the deployment is destroyed.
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

## Emails

- **Transport.** Mail reuses `nodemailer` and the `SMTP_*` settings of `routes/auth.js`. Without real SMTP settings
  (unset or placeholders), each email is written as an `.eml` file (mode 600) to `EMAIL_OUTBOX_DIR`, by default
  `~/.cloudsentinel/mail-outbox`.
- **Format.** Every email has plain text and HTML. Times are shown in UTC and Asia/Karachi.
- **Redaction.** Every email is redacted before sending. Removed: AWS account IDs, ARNs, `*.amazonaws.com` hostnames
  (load balancers, EKS endpoints, ECR registries), access keys, JWTs and `key=value` secrets. Templates only take
  project name, architecture, stage names, statuses, times and links. GitHub tokens and other project fields are
  never passed.
- **Dedupe.** One email per event per recipient. Keys: `pipeline:<run>`, `confirm:<project>:<commit>:<architecture>`,
  `started:<deployment>`, `ttl-warning:<deployment>`, and so on.
- **Rate limit.** At most `EMAIL_RATE_PER_HOUR` (default 20) per recipient. Addresses are stored only as SHA-256.

## Links

| Property | Value |
|---|---|
| Token form | `ad1.<id>.<nonce>.<HMAC-SHA256>`, keyed by HKDF of `AUTO_DEPLOY_LINK_SECRET` (else `JWT_SECRET`) |
| Bound to | the user, the project, the action, and a binding: the analysed commit and architecture for confirm, the applied plan hash for destroy. If the binding changed, the link is refused and not consumed |
| Expiry | 24 hours |
| Use | once; only SHA-256(token) is stored and it is marked used atomically |
| Session | needs a signed-in session of the same user |

The link opens `/cloud?project=<id>&link=<token>`. The panel reads it, removes it from the address bar and only
describes the action (`POST /links/describe`, which never acts). The action runs after the owner presses the button
(`POST /links/use`). Tokens travel in POST bodies, never in API URLs that the request log records.

## API

All routes need a signed-in user, and all answer 404 while the flag is off.

| Route | Who | Does |
|---|---|---|
| `GET /api/auto-deploy/:projectId/status` | owner, admin | latest run gate result, operator readiness, cost cap, deployment and timer |
| `POST /api/auto-deploy/:projectId/confirm` | owner | confirm the architecture and start the deployment |
| `POST /api/auto-deploy/:projectId/destroy` | owner (own project), admin (any) | destroy the deployment; another user's project answers 404 and nothing is destroyed |
| `POST /api/auto-deploy/links/describe` | the link's user | what the link would do |
| `POST /api/auto-deploy/links/use` | the link's user | perform it |

Administrators are the users whose email is listed in `ADMIN_EMAIL`. There is no route for the shared cluster or
platform. The Kubernetes side addresses only `cloudsentinel-p-<id>` (built from the numeric project ID) with the
explicit `--context`.

## Cost estimate

There was no numeric cost estimate in the code base before this feature, only notices. `services/autoDeploy/cost.js`
uses a deliberately pessimistic table of ap-south-1 list prices, rounded up:

| Resource | USD per hour |
|---|---|
| ECR repository | 0.001 |
| Log group | 0.002 |
| Secret | 0.001 |
| IAM | 0 |
| `db.t3.micro` RDS with 20 GB | 0.04 |
| Network load balancer per public component | 0.03 |

The estimate covers project resources only: the shared cluster, nodes and NAT belong to the administrator. A planned
type that is not in the table makes the estimate unknown, and an unknown estimate is refused. An unset
`INFRA_MAX_HOURLY_COST` also refuses.

## Setup

1. Run the migration: `cd backend && npm run migrate:auto-deploy` (migration 027, additive).
2. Set in `backend/.env` (see `.env.example`):
   - required: `AUTO_DEPLOY_ENABLED=true`, `INFRA_MAX_HOURLY_COST` (for example `0.10`), `ADMIN_EMAIL`,
     `PUBLIC_APP_URL`;
   - SMTP: `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`;
   - optional: `INFRA_AUTO_DESTROY_HOURS`, `AUTO_DEPLOY_MAX_ACTIVE`, `AUTO_DEPLOY_MAX_PER_USER`,
     `AUTO_DEPLOY_SWEEP_SECONDS`, `EMAIL_RATE_PER_HOUR`, `EMAIL_OUTBOX_DIR`, `AUTO_DEPLOY_LINK_SECRET`.
3. The operator settings stay as they are for a live session: `INFRA_APPLY_ENABLED`, the kill switch and
   `PROMOTE_*` (runbook section 4).
4. Set the project to `promote_target=eks`, `promote_approval=auto_after_gates`
   (`PUT /api/infrastructure/:id/promote-settings`).

## Tests

All tests use mocked Terraform, kube and mail transport, and an in-memory store. No AWS, Docker, cluster or SMTP is
used.

| Test file | Covers |
|---|---|
| `backend/test/auto-deploy-email.test.js` | configuration, redaction, dedupe, rate limit, file transport, both time zones, every template |
| `backend/test/auto-deploy-links.test.js` | single use, expiry, another user, tampering, binding mismatch |
| `backend/test/auto-deploy-confirm.test.js` | the happy path, the gates, an older passing run, settings, operator gate, cost cap, the shared environment missing, the image missing, the confirm link, the Promote hook |
| `backend/test/auto-deploy-guardrails.test.js` | the warning and the timer, re-arm after restart, idempotent destroy, failure emails, the kill switch, recovery destroy, limits, the idle-environment email |
| `backend/test/auto-deploy-routes.test.js` | the real HTTP routes: an owner cannot destroy another user's project, admin destroy, the shared cluster cannot be destroyed, the destroy link, flag off |
| `backend/test/auto-deploy-lifecycle.test.js` | the full state machine with every email checked for secrets, and flag off through `runForPipeline` |
| `backend/test/eks-workload.test.js` | a destroy re-plan replaces the read-only previous plan, and an old approval never applies |
| `frontend/src/utils/autoDeploy.test.js` | the countdown, both time zones, link parsing |

## Limits and notes

- **Restarts.** Deployments are tracked in the database. A deployment interrupted by a restart is handled by the next
  sweep:
  - `DEPLOYING` with the engine `APPLIED` becomes `ACTIVE`;
  - `NEEDS_OPERATOR_REVIEW` gets the recovery destroy;
  - if nothing was applied, it becomes `REFUSED`.
- **Signing in from a link.** The frontend sends unauthenticated users to `/login` and does not bring them back to the
  link afterwards. After signing in, the owner opens the link again.
- **Engine fix.** A re-planned destroy used to fail with "permission denied" on the read-only `destroy.tfplan`. The
  engine now removes the old file before re-planning. An approval of the old hash can never be used for the new plan,
  which is tested.
