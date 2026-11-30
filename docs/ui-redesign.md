# Frontend redesign

The frontend has one layout, one component kit and real API data only. When the API does not
report a value, the page says so ("Not reported", "Not assessed", or an empty state). It never
shows an estimate or a placeholder number.

## Layout

- **Sidebar, in this order:** Dashboard, Projects, CI/CD, Security Results (SAST, Dependency / SBOM, IaC, DAST),
  Kubernetes, Cloud, Monitoring, Secrets, Compliance. Settings and log out are at the bottom. On narrow screens the
  sidebar becomes a wrapped bar at the top of the page.
- **Component kit** (`frontend/src/components/ui.jsx`):
  - cards, KPI tiles, severity badges and pills;
  - percentage bars and the severity strip;
  - the pipeline stage timeline and tables;
  - the project selector;
  - the shared loading, empty and error states (`role="status"` and `role="alert"`, with a Retry button).
- **Project selector** (`frontend/src/lib/projectSelection.js`):
  - The list comes from `GET /projects`, which returns only the signed-in user's projects.
  - The choice is saved in `localStorage` per user id (`cloudsentinel_selected_project:<userId>`).
  - A `?project=<id>` in the address wins over the saved choice.
  - An id that is not in the user's own list, from the URL or from storage, is ignored and never requested.
  - Dashboard, Monitoring and Compliance also offer "All my projects".

## Pages and their data

| Page | Shows | Endpoints |
|---|---|---|
| Dashboard (FR-12) | Security score, open findings by severity, latest runs, per-project status (latest run, deployment, live URL), links to each project's SAST / Dependency / IaC / DAST results | `POST /governance/sync`, `GET /governance/summary?status=OPEN`, `GET /projects/:id/pipelines`, `GET /auto-deploy/:id/status` |
| CI/CD | Timeline SAST → Dependency → IaC → DAST → Promote with status, duration and finding count per stage; DAST card with "Test environment: …" and the staging URL; NEEDS FIX (file, line, error, how to fix); live URL card; run history | `GET /projects/:id/pipelines`, `GET /reports/projects/:id/executions/:executionId`, `GET /deployment/:id/history`, `GET /auto-deploy/:id/status` |
| Security Results | The existing SAST, Dependency / SBOM, IaC and DAST pages under the shared selector (`/results/sast`, `/results/dependencies`, `/results/iac`, `/results/dast`) | unchanged |
| Kubernetes | EKS projects: pods, deployments, load balancer (assigned / pending), Kyverno score and per-policy results, live URL, TTL countdown, Destroy. Other projects: the Minikube inventory, usage, Kyverno and RBAC | `GET /cluster/projects/:id/kubernetes`, `GET /kubernetes/projects/:id/{rbac,usage}`, `GET /auto-deploy/:id/status` |
| Cloud | EKS deployment (live URL, health, TTL, Destroy), load balancer and pod readiness, AWS network snapshot, static deployment, infrastructure workflow with eligibility in plain language | `GET /auto-deploy/:id/status`, `GET /cluster/projects/:id/kubernetes`, `GET /cloud/projects/:id/network`, `GET /infrastructure/:id/deployment-eligibility` |
| Monitoring (FR-19) | Live alert list (Critical highlighted); details with description, timestamp and affected component; Acknowledge / Resolve with a note; related logs (±5 min); live log stream (refreshes every 5 s, can be paused); monitoring status and metrics, Prometheus alerts and events | `GET /monitoring/alerts`, SSE `GET /monitoring/stream` (falls back to polling), `PATCH /monitoring/alerts/:id`, `GET /monitoring/alerts/:id/context`, `GET /monitoring/logs`, `GET /cluster/projects/:id/monitoring` |
| Secrets (FR-20) | Masked secrets with metadata; expiry and rotation status, with warnings before expiry; rotation policy per secret and per secret type; Rotate dialog; actions hidden when not allowed; hardcoded secrets found by SAST / IaC; which secrets are injected (not reported) | `GET /cluster/projects/:id/secrets`, `PUT /secrets/projects/:id/policies`, `GET /governance/findings?project=&search=` |
| Compliance (FR-18) | Score, controls passed / failed / without assessment, open findings, OWASP Top 10 and CIS mapping with per-category percentage bars, PDF and JSON export | `POST /governance/sync`, `GET /governance/summary`, `GET /governance/export/compliance` |

The governance analytics charts moved from `/dashboard` to `/analytics`. The findings list stays at `/findings`
and the reports at `/reports`.

## Wording cleaned up

- No SonarQube / ZAP wording anywhere:
  - the legacy Sonar metrics block on the SAST page is removed;
  - the "ZAP rule" column header in the historical DAST diagnostics is now "Rule".
- Deployment eligibility codes are shown in plain language. For example, `PENDING_EVIDENCE` becomes "Waiting for
  pipeline results", and reason codes become sentences.
- Two misleading numbers were removed:
  - SAST "Files Scanned" was calculated as issues × 1.8. It is replaced by real severity tiles.
  - IaC "Files Scanned" counted only files that had findings. It is renamed to "Files with findings".

## Secrets roles, rotation and policies (FR-20.3-20.6)

Every secrets endpoint checks the caller's role and returns it. The Secrets page shows only the actions the API
allows.

| Role | Who | Can |
|---|---|---|
| owner | the project's user | see metadata, set policies and type policies, rotate, add and remove members |
| admin | an email in `SECRETS_ADMIN_EMAILS` | the same as the owner, on any project |
| member | a `project_members` row (added by the owner) | see metadata only, with values masked; every write answers 403 |
| anyone else | | 404 on every endpoint (the project's existence is not disclosed) |

| Endpoint | What it does |
|---|---|
| `GET /secrets/projects` | Projects whose secrets the caller can open: their own, plus shared ones marked read-only |
| `GET /secrets/projects/:id` | Works for both Minikube and EKS projects. Each row has its metadata, the effective policy (its own, or inherited from its type), `role`, `canEditPolicies`, `canRotate` (with the reason when it can't), the last rotation (who and when), and which deployments use it (`usedBy`) |
| `PUT /secrets/projects/:id/policies` | Sets rotation days and an expiry date. The secret is verified on the cluster where the project runs (Minikube or EKS). Returns `policy`, `role` and `canEditPolicies` |
| `PUT /secrets/projects/:id/type-policies` | Sets rotation days per Secret type. A secret without its own policy inherits its type's, including secrets created later |
| `POST /secrets/projects/:id/:name/rotate` | See "Rotation" below |
| `GET /secrets/projects/:id/injection` | Per Deployment: the secrets its pods receive through `envFrom`, `env valueFrom`, volumes (including projected volumes) and image pull secrets. Names only, never values |
| `GET`, `POST`, `DELETE /secrets/projects/:id/members[/:userId]` | Read-only members, added by email. Members see the list without emails |

### Rotation

What `POST /secrets/projects/:id/:name/rotate` does depends on how the secret is managed:

- **Plain Kubernetes Secret** (Minikube or EKS):
  - a new random value is generated for each key;
  - the values are sent to `kubectl patch --patch-file /dev/stdin`, so they never appear on a command line.
- **Secret managed by an ExternalSecret:**
  - `scripts/rotate-secret.sh` writes a new random value per key to the project's own `cloudsentinel/p-<id>/...` secret in AWS Secrets Manager;
  - the script generates the values itself and passes them to the AWS CLI through a private file;
  - the ExternalSecret is then annotated `force-sync=<time>`.
- **After either:** the Deployments that use the secret are restarted.
- **Refused with 409:**
  - TLS, service-account, image-pull and Helm secrets;
  - the RDS-managed database password;
  - ExternalSecrets that point to another project's secret;
  - the protected projects 11, 13 and 17.
- **Recorded:**
  - who rotated and when goes into `secret_rotations`;
  - the action is audit-logged as `secret_rotated`, with the key count only.
- **Never:** a value is never returned, logged or stored.
- **Writes allowed:** only `patch secret`, `annotate externalsecret force-sync=<n>` and `rollout restart deployment/<name>`, each inside the project's namespace.

### Expiry

When a secret's expiry date is within `SECRETS_EXPIRY_WARN_DAYS` (default 14) or has passed:

- the existing in-app alert is still raised;
- one email per secret and expiry date goes to the project owner (`secret_expiry_notices`, checked hourly) through the auto-deploy mailer;
- the email has no values in it.

## Monitoring (FR-19.3, 19.5)

- **Acknowledgement:** acknowledging an alert stores `acknowledged_by` (the user's email) and `acknowledged_at`. The API returns them as `acknowledgedBy` and `acknowledgedAt`.
- **Audit log:** each acknowledge or resolve is logged as `alert_acknowledged` / `alert_resolved`, without the note text.
- **Log stream:** `GET /monitoring/logs/stream?projectId=&source=` is a Server-Sent Events stream with the same scoping as `/logs`:
  - another user's project answers 404;
  - kyverno logs are admin-only.
- **How the stream works:** the server polls Loki every 3 s and sends only lines it has not sent before. When Loki fails it sends a `status` frame.
- **On the page:** the Monitoring page uses the stream. If the stream fails, it polls `/logs` every 5 s and tries the stream again every minute.

## Dashboard summary and Promote duration

- `GET /projects/summary` returns, for each of the caller's projects:
  - the latest run;
  - open findings by severity;
  - the current deployment: status, live URL (or "pending"), health and auto-destroy time.

  It also returns the newest runs across projects.
- The Dashboard now makes two requests in total (this summary plus `/governance/summary`), and the Projects and Project details pages use the same summary.
- The Promote stage records `durationMs`. The execution report has a Promote row with its duration, and the CI/CD timeline shows it.

## Pages finished in this round

- **Projects:**
  - real status per project: latest run, open findings, deployment and live URL;
  - register and delete with dialogs;
  - removed: the local "saved for now" fallback that showed projects the server never stored, and the invented "Active" / "Pending" statuses.
- **Project details:** KPIs, repository, open findings, links to every result page, recent runs and scan history. Opening a project makes it the remembered selection.
- **Execution report:** a stage timeline (Promote included), KPIs, gates, NEEDS FIX, findings per scanner, and JSON / HTML / print exports.
- **DAST, Dependency / SBOM and IaC:**
  - the shared selector and KPI tiles;
  - before the first scan the counts say "Not reported", not 0;
  - `alert()` popups are replaced by toasts.
- **`/findings`, `/analytics`, `/reports`:** the remembered project selector. The URL still drives the query.

## UI review fixes

- **Security score:** one definition, used by the Dashboard, Analytics, Compliance and the reports; see
  [security-score.md](security-score.md). "How this is calculated" is shown next to the score on every page.
- **De-duplication:**
  - Findings page and exports: one row per project + rule / CVE + location, with every scanner listed.
  - Dependency and IaC pages: rows from the latest completed scan only, with one row per CVE + package + version or
    per rule + file + line. Totals are computed from those rows, and the page says how many duplicates were merged.
  - Before this, rows from every past scan were returned. On the local data that was 403 rows for 119 unique
    dependency findings, and 218 rows for 67 unique IaC findings.
- **Compliance pass rate per category:** assessed controls passed / assessed controls, for each OWASP category and
  CIS Docker control.
  - OWASP: a project-category slot passes when the project has a complete scan from a scanner that can detect that
    category and the scan found no unresolved violation. It fails when there is an unresolved mapped violation.
  - Categories no scanner covers (Insecure Design, Logging and Monitoring Failures, Mishandling of Exceptional
    Conditions) say "No assessed controls" and give the reason.
- **Language detection:** the majority by bytes among programming languages, from GitHub's `/languages` endpoint.
  HTML, CSS and templates never count. Python manifests set the framework (FastAPI, Flask, Django).
- **Promote card:** one short plain sentence, for example "Skipped: shared EKS environment not running". It never
  contains environment variable names and is never cut off.
- **Cloud page:**
  - the EKS deployment and live URL stay on top;
  - network, eligibility evidence, CIDR, network review and the manual Workload panel are in a collapsed
    "Advanced (admin)" section, loaded only when it is opened;
  - AWS account IDs are masked in every API response before display (`frontend/src/lib/redact.js`).
- **SAST page:** a completed scan with 0 findings reads "Scan clean, no findings". Dates are in local time. Medium
  findings are no longer counted as Info.
- **Monitoring alerts from real events** (`backend/services/eventAlerts.js`, plus a Kyverno rule in
  `threatDetection.js`):
  - blocked runs (HIGH) and NEEDS FIX runs (MEDIUM);
  - open hardcoded-secret findings from SAST and IaC (at least HIGH);
  - each Kyverno-blocked admission in a project namespace (HIGH);
  - CloudTrail suspicious API calls: stopped logging, deleted trails or flow logs, world-open ingress, new access
    keys, policy attachments, failed console sign-ins, root use. Only when `CLOUDTRAIL_ALERTS=on`; read-only
    `lookup-events`; off by default.
  - Each alert has a severity, the affected component, the event time and a dedupe key.
- **Loki status:** `GET /monitoring/logs/status` answers in plain words (reachable / unreachable / not configured),
  and the Monitoring page shows a banner when Loki is not reachable.
- **Add secret** (`POST /secrets/projects/:id/secrets`, owner or admin):
  - stores the secret in a Kubernetes Secret, in AWS Secrets Manager (KMS-encrypted; on EKS also as an ExternalSecret
    so pods can use it), or both;
  - rotation days and expiry date are set at creation;
  - the value goes to kubectl or `scripts/create-secret.sh` on stdin only, and is never returned, logged or shown again;
  - the dialog states the encryption that applies: on Minikube a Kubernetes Secret is base64 only, not encrypted at rest;
  - for Minikube projects, Secrets Manager is offered only when `SECRETS_AWS_ENABLED=on`.
- **Robustness:**
  - a panel that cannot render the data it receives shows an error card instead of blanking the page;
  - the Auto deploy panel no longer crashes when the cost estimate is missing.

## Still not provided

| Missing | Where | What the page does now |
|---|---|---|
| The load-balancer hostname, RBAC and usage for EKS in `GET /cluster/projects/:id/kubernetes` | Kubernetes on EKS | Load balancer shown as assigned / pending; the URL comes from the auto-deploy status |
| Search with several terms in `GET /governance/findings` | Secrets: hardcoded secrets | Five single-term searches merged on the page |
| Projects shared with members on pages other than Secrets | Every other page | Members see shared projects on the Secrets page only; the other endpoints remain owner-only |

## Tests

- Backend: `backend/test/secrets-service.test.js`, `backend/test/monitoring-ack-stream.test.js`, `backend/test/project-summary.test.js` (401 / 403 / 404 for every new endpoint).

- `frontend/src/utils/views.test.js`: the view helpers.
- `frontend/tests/redesign-render.test.cjs`:
  - navigation order and project selection;
  - the kit's honest states;
  - Dashboard, CI/CD timeline, Monitoring, Secrets, Compliance bars and the Kubernetes EKS / Minikube views;
  - a check that the app contains no SonarQube / ZAP wording and no "Files Scanned" number.
- `frontend/test/redesign.spec.js` (Playwright, mocked API):
  - Dashboard: KPIs, project table and results in two clicks;
  - the project choice is remembered across pages, and an id the user does not own is never requested;
  - CI/CD: timeline and NEEDS FIX;
  - Monitoring: Critical highlight, Acknowledge, related logs and the live log stream refreshing;
  - Secrets: masked values, warnings, hardcoded findings and the Rotate dialog;
  - Kubernetes on EKS: load balancer pending, TTL countdown and Destroy;
  - mobile widths.
