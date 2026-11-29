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

## Not provided by the backend (shown as empty / "not reported")

| Missing value or endpoint | Where | What the page does now |
|---|---|---|
| Which secrets each pod receives (`envFrom` / volume references), for example `usedBy` on `GET /cluster/projects/:id/secrets` | Secrets: "Injected into the running container" | Empty state "Not reported by the API" |
| An endpoint that rotates a secret, for example `POST /secrets/projects/:id/rotate` | Secrets: Rotate | A dialog with the real rotation guide and command from the API; nothing is rotated from the browser |
| A rotation policy per secret type, for example `PUT /secrets/projects/:id/type-policies` | Secrets: "Rotation policy by secret type" | Sets the policy on every current secret of that type through the per-secret endpoint; secrets created later do not inherit it |
| A policy endpoint for EKS secrets: `PUT /secrets/projects/:id/policies` checks secrets on Minikube only. EKS rows also have no `policy`, `role`, `canEditPolicies` or `rotation` guide | Secrets on EKS projects | Policy editing is hidden for EKS projects |
| Roles beyond owner / platform admin | Secrets: role-based access | Actions are shown for owner and admin, and hidden when `canEditPolicies` is false or the policy table is missing |
| A streaming log endpoint, for example SSE `GET /monitoring/logs/stream` | Monitoring: live log stream | Polls `GET /monitoring/logs` every 5 s for newer lines |
| When and by whom an alert was acknowledged (`acknowledged_at`, `acknowledged_by`) | Monitoring: alert details | Shows the Acknowledged status and the note only |
| A per-project status summary, for example `GET /dashboard/projects` | Dashboard: project table | Two requests per project, for the 12 newest projects |
| Promote stage duration (`promote_result` has no timing) | CI/CD timeline | "—" |
| The load-balancer hostname, RBAC and usage for EKS projects in `GET /cluster/projects/:id/kubernetes` | Kubernetes on EKS | Load balancer shown as assigned / pending; the live URL comes from the auto-deploy status; usage is on the Monitoring page; no RBAC panel |
| A pass rate per OWASP category or CIS control | Compliance: category bars | Bars show each category's share of the mapped findings, labelled "not a pass rate" |
| Search with several terms in `GET /governance/findings` | Secrets: hardcoded secrets | Five single-term searches merged on the page |

## Tests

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
