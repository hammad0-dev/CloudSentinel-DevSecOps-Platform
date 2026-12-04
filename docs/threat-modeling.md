# Threat modeling and attack surface analysis (Module 3)

CloudSentinel builds a threat model of each project's repository. It runs as the first pipeline stage, and from the
Threat model page on demand. Everything is deterministic and rule-based: there are no language model calls. Every
threat names the rule that produced it and the repository file (and line where possible) that triggered the rule.

Code: `backend/services/threatModel/` (`architecture.js`, `attackSurface.js`, `rules.js`, `stride.js`, `severity.js`,
`controls.js`, `store.js`, `report.js`, `index.js`), `backend/routes/threatModel.js`, `frontend/src/pages/ThreatModel.jsx`.

## 1. What is read

The repository is cloned shallowly, like the scan stages. Files are read with `eksWorkload.localSource` in its lenient
mode, within these bounds: 5000 paths, 400 files, 256 KB per file. Anything over a bound is skipped, listed, and the
model is marked partial.

| Source | Used for |
|---|---|
| `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile` | components (frontend / backend), framework, database clients (`eksWorkload.unitsFrom`, `repositoryArchitecture.analyze`) |
| Python / JavaScript / TypeScript source | routes (Express / Koa / Fastify, Flask, FastAPI, Django `urls.py`) and code facts: authentication, sessions, rate limiting, security headers, CSRF, logging, password hashing, CORS `*`, debug mode, string-built SQL, shell commands, eval / unsafe deserialization, uploads, outbound requests from request data, database TLS, credential-like literals |
| `Dockerfile` | `FROM` (pinned or not), `EXPOSE`, `USER`, secret-like `ENV`/`ARG` names, remote `ADD` |
| Sub-folder `Dockerfile` that serves static files (nginx, httpd, caddy; no `package.json`) | the frontend component of a three-tier layout, detected by the same `eksWorkload.unitsFrom` the EKS generator and the pipeline use |
| nginx configuration of that frontend (`*.conf`, `*.conf.template`, up to 10 files, two folders deep) | `add_header` security headers, `limit_req` / `limit_conn`, `autoindex`, `ssl_certificate`, `proxy_pass` targets (file:line only) |
| `docker-compose*.yml` | services, published ports, privileged, host network |
| Kubernetes YAML | `Service` type (LoadBalancer / NodePort / ClusterIP), `Ingress` (TLS, hosts), security context (privileged, privilege escalation, host network, hostPath, runAsNonRoot, runAsUser 0, readOnlyRootFilesystem), resource limits, Secret references |
| Terraform (`*.tf`) | `publicly_accessible`, `storage_encrypted = false`, security groups open to `0.0.0.0/0`, public bucket ACLs |
| `.env.example` / `.env.sample` | environment variable names only |

Secret values are never stored. Environment variables are kept by name. A credential-like literal in code is recorded
only as `file:line`; the value is discarded, and the unit test checks that it appears nowhere in the stored model.

When the repository has no Dockerfile or Kubernetes manifests, the model describes what CloudSentinel itself deploys:
- a generated non-root Dockerfile (UID 10001, pinned base);
- a `NodePort` Service on Minikube staging, and a `LoadBalancer` for the public component on EKS;
- `ClusterIP` for a backend that sits behind a frontend.

Evidence for these entries points at the platform files that generate them (`backend/services/eksManifests.js`).

## 2. Architecture model (FE-1, FE-2)

- **Components**: `{ id, name, type, kind, stack, framework, port, boundary, public, evidence, facts }`.
  - `type` is `external_entity`, `process` or `data_store`.
  - `kind` is one of `user`, `github`, `ci_pipeline`, `frontend`, `backend`, `container`, `k8s_service`, `load_balancer`, `database` or `secret_store`.
- **Flows**: `{ id, from, to, protocol, port, crossesTrustBoundary, carries }`.
  - `carries` lists any of `user_data`, `credentials`, `secrets`, `code`.
  - A database flow also records its TLS state: `on`, `off`, `unverified` or `not_detected`.
- **Trust boundaries**:
  - **Internet**: users and GitHub;
  - **Build (CI)**: the CloudSentinel pipeline;
  - **Cluster**: application processes, containers, Services and load balancers;
  - **Data tier**: databases and secret storage.
- **Three-tier layout** (`frontend/` with its own Dockerfile and static files, `backend/`, a database): the frontend is a
  `frontend` component with `stack: static` and `facts.webServer`, the **public entry point** (the load balancer routes to it).
  The backend and its container are cluster-internal, so the backend's threats are rated with internal exposure and the web-tier
  threats (security headers, rate limiting, DOM XSS) move to the frontend. A frontend has no routes of its own: its entry points
  are its nginx `proxy_pass` locations, listed in the attack surface as a reverse proxy.
- **Architecture**: `one-tier`, `two-tier` or `three-tier` (from `eksWorkload.classify`), `static`, or `partial`.
  - A layout that is not standard, or a language other than Python / Node.js, gets a partial model of what could be detected. It never crashes.

## 3. STRIDE per element (FE-3)

| Element type | Categories analysed |
|---|---|
| External entity | Spoofing, Repudiation |
| Process | Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| Data store | Tampering, Repudiation, Information disclosure, Denial of service |
| Data flow | Tampering, Information disclosure, Denial of service |

Each rule lists one or more categories. Categories that do not apply to an element's type are dropped. A rule whose
categories all drop produces nothing, so every stored threat has at least one valid category; the database also
enforces this with `threats_stride_check`.

### Rule table

There are 46 rules (`backend/services/threatModel/rules.js`). "Route-based" rules are exploited through the
component's HTTP routes, so the missing-authentication factor of the severity formula applies to them.

| Rule | STRIDE | Applies to | Title (condition) | Impact | Controls | References |
|---|---|---|---|---|---|---|
| TM-S-01 | S | frontend, backend | **Credential stuffing and brute force on login routes**. Authentication routes accept unlimited attempts: no rate limiting library was detected for this component. | credentials | Monitoring / alerts | CWE-307, A07:2021 |
| TM-S-02 | S, E | frontend, backend | **API reachable without authentication**. The component exposes HTTP routes, and no authentication mechanism (session, JWT, OAuth, login_required) was found in its code. (route-based) | user data | ML DAST | CWE-306, A07:2021 |
| TM-S-03 | S | user | **User impersonation with stolen session or credentials**. The application has login or token routes, so a stolen cookie, token or password lets someone act as that user. | credentials | ML DAST | CWE-287, CWE-384, A07:2021 |
| TM-S-04 | S | github | **Forged push event or compromised repository account**. Pipeline runs are triggered by GitHub push events. A forged webhook or a stolen GitHub token could start a run or push code that gets deployed. | credentials | Monitoring / alerts | CWE-345, A08:2021 |
| TM-S-05 | S | load_balancer | **Server identity not proven to clients (no TLS at the edge)**. No TLS configuration was found for the public entry point, so clients cannot verify they are talking to this service. | user data | ML DAST | CWE-295, CWE-319, A02:2021 |
| TM-T-01 | T, I | backend, frontend | **SQL injection through string-built queries**. A database query is built with string concatenation, formatting or template literals. (route-based) | user data | ML SAST, ML DAST | CWE-89, A03:2021 |
| TM-T-02 | T, E | backend, frontend | **OS command injection**. The code runs shell commands (child_process / os.system / subprocess with shell=True). (route-based) | credentials | ML SAST, ML DAST | CWE-78, A03:2021 |
| TM-T-03 | T, E | backend, frontend | **Code execution through eval or unsafe deserialization**. The code evaluates strings or deserializes data with eval, Function, pickle, yaml.load or similar. (route-based) | credentials | ML SAST | CWE-502, CWE-95, A08:2021 |
| TM-T-04 | T | backend, frontend | **Vulnerable or malicious third-party package**. The component installs third-party packages from its dependency manifest; a vulnerable or hijacked package runs with the application's rights. | user data | Dependency scan (Trivy), Container image scan (Trivy) | CWE-1104, CWE-1395, A06:2021 |
| TM-T-05 | T | container | **Unpinned container base image**. The repository Dockerfile uses a base image without a fixed tag or digest (or the latest tag). | user data | IaC + committed-secret scan (Trivy), Container image scan (Trivy) | CWE-1357, A08:2021 |
| TM-T-06 | T | backend, frontend | **Cross-site request forgery on state-changing routes**. The component uses cookie-based sessions and has POST/PUT/PATCH/DELETE routes, and no CSRF protection was detected. (route-based) | user data | ML DAST | CWE-352, A01:2021 |
| TM-T-07 | T, I | flow | **Traffic from the internet over plain HTTP**. Requests cross the internet trust boundary without TLS configured in the repository. | user data | ML DAST | CWE-319, A02:2021 |
| TM-T-08 | T, I | flow | **Database connection without verified TLS**. The application connects to the database with TLS disabled, with certificate verification turned off, or without TLS configured. | user data | none | CWE-319, CWE-295, A02:2021 |
| TM-T-09 | T | ci_pipeline | **Malicious code entering the build**. Every push is cloned, built and deployed. Malicious code, a backdoored dependency or a committed secret would travel through the pipeline. | credentials | ML SAST, Dependency scan (Trivy), IaC + committed-secret scan (Trivy), Container image scan (Trivy) | CWE-494, A08:2021 |
| TM-T-10 | T, I | backend, frontend | **Path traversal through file routes**. The component has upload or file routes; file names from requests can reach the filesystem. (route-based) | user data | ML SAST, ML DAST | CWE-22, A01:2021 |
| TM-R-01 | R | backend, frontend | **Actions are not logged**. No logging library or logger was found in the component's code. | other | Monitoring / alerts | CWE-778, A09:2021 |
| TM-R-02 | R | user | **User actions cannot be attributed**. The application has authenticated users but no audit logging was detected. | other | Monitoring / alerts | CWE-778, A09:2021 |
| TM-R-03 | R, T | database | **Data changes without an audit trail**. The application writes to this database and no application logging was detected, so data changes are not attributable. | user data | Monitoring / alerts | CWE-778, A09:2021 |
| TM-R-04 | R | github | **Unattributed changes to the deployed code**. Commits can be authored under any name unless commit signing is enforced. | other | none | CWE-345 |
| TM-I-01 | I | backend, frontend | **Hard-coded credential in source code**. A value that looks like a password, key or token is assigned as a literal in the code (the value itself is not stored by CloudSentinel). | secrets | IaC + committed-secret scan (Trivy), ML SAST | CWE-798, A07:2021 |
| TM-I-02 | I | secret_store | **Secrets exposed through environment variables**. The application reads secrets from environment variables. Environment values can leak through crash reports, debug pages, child processes or anyone allowed to describe the pod. | secrets | IaC + committed-secret scan (Trivy), Secrets module | CWE-526, CWE-200, A05:2021 |
| TM-I-03 | I | backend, frontend | **Debug mode exposes internals**. Debug mode or development error pages are enabled in the code. (route-based) | user data | ML SAST, ML DAST | CWE-489, CWE-209, A05:2021 |
| TM-I-04 | I | backend, frontend | **Any website can read API responses (CORS *)**. CORS allows every origin. (route-based) | user data | ML DAST | CWE-942, A05:2021 |
| TM-I-05 | I, T | backend, frontend | **Missing browser security headers**. The public component sets no security headers middleware (helmet / Talisman / SecurityMiddleware). | other | ML DAST | CWE-693, CWE-1021, A05:2021 |
| TM-I-06 | I, T | database | **Database reachable from outside the data tier**. The database port is published to all interfaces or the database is marked publicly accessible. | user data | IaC + committed-secret scan (Trivy) | CWE-668, A05:2021 |
| TM-I-07 | I | backend, frontend | **Passwords stored without a password hash**. The component has registration or login routes, and no password hashing library (bcrypt, argon2, werkzeug, passlib) was found. (route-based) | credentials | ML SAST | CWE-256, CWE-916, A02:2021 |
| TM-I-08 | I | container | **Secret baked into the container image**. The Dockerfile sets a secret-like ENV or ARG (name only recorded). | secrets | IaC + committed-secret scan (Trivy), Container image scan (Trivy) | CWE-538, CWE-798, A05:2021 |
| TM-I-09 | I | database | **Database storage not encrypted**. Terraform disables storage encryption for the database. | user data | IaC + committed-secret scan (Trivy) | CWE-311, A02:2021 |
| TM-I-10 | I, S | backend, frontend | **Server-side request forgery**. The component makes outbound HTTP requests to a URL taken from the request. (route-based) | credentials | ML SAST | CWE-918, A10:2021 |
| TM-I-11 | I | load_balancer | **Infrastructure open to the whole internet**. A Terraform security group allows ingress from 0.0.0.0/0, or a bucket ACL is public. | user data | IaC + committed-secret scan (Trivy) | CWE-284, A05:2021 |
| TM-D-01 | D | backend, frontend | **Request flooding without rate limiting**. The public component has no rate limiting, so one client can send unlimited requests. (route-based) | availability | Monitoring / alerts | CWE-770, A04:2021 |
| TM-D-02 | D | container | **Container without CPU and memory limits**. The repository's Kubernetes manifest sets no resource limits for the container. | availability | Kyverno policies, IaC + committed-secret scan (Trivy) | CWE-770, A04:2021 |
| TM-D-03 | D | backend, frontend | **Unbounded file uploads**. The component accepts file uploads and no size limit was detected. (route-based) | availability | ML SAST | CWE-400, CWE-434, A04:2021 |
| TM-D-04 | D | database | **Database exhaustion**. All application requests share this database; expensive queries or too many connections exhaust it. | availability | Monitoring / alerts | CWE-400, A04:2021 |
| TM-D-05 | D | load_balancer | **Volumetric attack on the public entry point**. The load balancer is the single public entry point of the application. | availability | Monitoring / alerts | CWE-400, A04:2021 |
| TM-D-06 | D, T | flow | **Deployment can be disrupted by a broken or hostile push**. The pipeline deploys whatever passes the gates to the cluster. | availability | Kyverno policies | CWE-400 |
| TM-E-01 | E | container | **Container runs as root**. The repository Dockerfile has no non-root USER (or the manifest allows root). | credentials | Kyverno policies, IaC + committed-secret scan (Trivy) | CWE-250, A05:2021 |
| TM-E-02 | E | container | **Privileged container or host access**. The container is privileged, allows privilege escalation, or uses the host network or a hostPath volume. | credentials | Kyverno policies, IaC + committed-secret scan (Trivy) | CWE-250, CWE-269, A05:2021 |
| TM-E-03 | E, T | backend, frontend | **Unrestricted file upload leading to code execution**. Uploaded files are accepted; if they are stored where they can be served or executed, an attacker uploads a script. (route-based) | credentials | ML SAST, ML DAST | CWE-434, A04:2021 |
| TM-E-04 | E | backend, frontend | **Administrative routes reachable without authorization**. Routes with administrative or internal names exist and no authentication mechanism was detected for the component. (route-based) | credentials | ML DAST | CWE-285, CWE-862, A01:2021 |
| TM-E-05 | E | container | **Writable root filesystem**. The repository's manifest does not set readOnlyRootFilesystem. | credentials | IaC + committed-secret scan (Trivy) | CWE-732, A05:2021 |
| TM-E-06 | E, I | ci_pipeline | **Pipeline credentials give cluster and registry control**. The pipeline holds credentials to push images and apply manifests to the cluster. | credentials | Auto-deploy architecture confirmation, Monitoring / alerts | CWE-269, A01:2021 |
| TM-T-11 | T, I | frontend | **DOM-based cross-site scripting in the browser code**. The frontend's JavaScript writes HTML into the page from a value that is not a constant. | user data | ML SAST, ML DAST | CWE-79, A03:2021 |
| TM-T-12 | T, I | frontend | **Reverse proxy target taken from the request**. The nginx `proxy_pass` target contains a request variable. | user data | ML DAST | CWE-918, A10:2021 |
| TM-I-13 | I | frontend | **Directory listing enabled on the static web server**. The nginx configuration sets `autoindex on`. | other | ML DAST | CWE-548, A05:2021 |
| TM-I-12 | I | secret_store | **Secrets readable by anything in the namespace**. Secrets are mounted into or referenced by pods; any compromised pod or user with read access to Secrets in the namespace can read them. | secrets | Secrets module | CWE-522, A01:2021 |

Rules for a static frontend (nginx) are TM-T-11 (DOM-based XSS: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or jQuery `.html()` from
a non-constant; clearing with `''` is not a hit), TM-T-12 (a `proxy_pass` target built from a request variable) and TM-I-13 (`autoindex on`). TM-I-05 and TM-D-01 also apply
to it (no `add_header` security headers, no `limit_req`). TM-T-04 (packages) does not: a static frontend has none.

Each rule also has an impact text, specific mitigation steps, and a `match` (CWE ids, an identity pattern or a Kyverno
policy) that links scan findings to the threat.

## 4. Severity (FR-10.4)

```
likelihood = exposure + noAuth
  exposure: public 3 (reachable from the internet) | internal 2 (cluster or data tier) | build-only 1 (CI, GitHub)
  noAuth:   +1 for route-based rules when the component has routes and no authentication mechanism was detected
impact     = credentials or secrets 3 | user data 2 | availability or other 1
score      = likelihood x impact   (1..12)
severity   = CRITICAL >= 8 | HIGH 6-7 | MEDIUM 3-5 | LOW 1-2
```

Examples:

| Case | Calculation | Severity |
|---|---|---|
| Public API without authentication, user data | (3 + 1) x 2 = 8 | CRITICAL |
| Secrets in the cluster's environment | 2 x 3 = 6 | HIGH |
| CI pipeline credentials | 1 x 3 = 3 | MEDIUM |
| Database exhaustion | 2 x 1 = 2 | LOW |

`likelihood_score`, `impact_score` and the explanation are stored with every threat. The detail panel shows them as
"Likelihood 4 x impact 2 = 8".

## 5. Controls and statuses (FE-5)

**Pipeline controls.** Stage names come from `orchestrator.js`; each ran when it has a completed record for the execution.

| Control | Stage | Evidence of a run |
|---|---|---|
| ML SAST | SAST | `scan_history` (SAST, completed) |
| Dependency scan (Trivy) | Dependency | `dependency_scans` |
| IaC + committed-secret scan (Trivy) | IaC | `iac_scans` |
| Container image scan (Trivy) | Deploy | `image_scans` (completed or blocked) |
| ML DAST | DAST | `dast_scans` |
| Kyverno policies | Deploy | `deployment_history.policy_validation` (server dry-run) |

**Platform controls without a pipeline check:**
- Secrets module;
- Monitoring / alerts;
- Auto-deploy architecture confirmation.

**Statuses.** After the last stage that runs, whether the pipeline succeeded or stopped, each threat of that execution's
model gets one status:

| Status | Meaning |
|---|---|
| `CONFIRMED` | A finding of the same execution matches the rule. The match uses CWE references, the rule's identity pattern on the normalized governance finding, or the Kyverno policy name of an admission denial. SAST and IaC findings must sit in the threat's component directory. Linked findings are stored and shown. |
| `MITIGATED` | At least one mapped pipeline control ran in the execution and reported nothing matching. |
| `NOT_COVERED` | No pipeline stage checks this threat, so it needs manual review. |
| `PENDING` | Mapped pipeline controls have not run, for example because the pipeline stopped early. |

A model built on demand takes its statuses from the project's latest pipeline execution, which is named in the summary.

## 6. Pipeline stage

The "Threat model" stage runs first, before SAST, on its own shallow clone.
- **Informational.** It never stops the pipeline. On any error it stores a `SKIPPED` model with the reason (credentials redacted) and the pipeline continues.
- **Kept out of `stages_completed`.** The gates, deployment eligibility, promote and alerts read that list, so they behave exactly as before. The CI/CD timeline and the run report read the stage from `threat_models`.
- **Shown only where a model exists.** Runs without a model have no row, so their report IDs are unchanged.
- **Switch.** `THREAT_MODEL_STAGE=off` disables both the stage and the status update.

## 7. Storage and governance (FE-6)

**Tables.** Migration `033_threat_model.sql` (`npm run migrate:threat-model`, idempotent) creates:
- `threat_models`: per execution or on demand. Holds the status, architecture, model / attack surface / summary JSON and the error.
- `threats`: one row per threat. Holds STRIDE `text[]`, severity factors, mitigation, references, controls, status, linked findings, evidence and fingerprint.

There are indexes on project, execution, severity and status.

**Governance.** Threats are also imported into governance as source `THREAT_MODEL`. The classification is
`HOTSPOT_REVIEW`, and OWASP Top 10 2021 mapping comes from the rule's references. A modeled threat is a hypothesis,
not a scanner finding, so:
- it is listed only when the Threat model source is selected (findings page, exports, reports);
- it never counts in the security score or the dashboard's open-finding counts;
- it is never part of the pipeline gate (`checkCriticalFindings` is unchanged).

## 8. API

All routes need a signed-in user and are owner-only.

| Method | Path | Returns |
|---|---|---|
| GET | `/api/threat-model/summary[?project=]` | latest model summary per project (dashboard) |
| GET | `/api/threat-model/:projectId/latest?severity=&stride=&status=&component=` | model, attack surface, summary, threats |
| GET | `/api/threat-model/:projectId/threats/:threatId` | one threat with linked findings and evidence |
| GET | `/api/threat-model/:projectId/history` | earlier models with counts |
| GET | `/api/threat-model/:projectId/report.pdf` | PDF report |
| POST | `/api/threat-model/:projectId/run` | run now (clones like the pipeline); 409 while one is running |

## 9. Limitations

- **Static analysis of repository files only.** Runtime configuration, cloud settings and infrastructure outside the repository are not seen. Kubernetes YAML is read line by line: anchors, templating (Helm) and generated manifests are not interpreted.
- **Rule-based.** A threat without a rule is not listed, and a pattern can miss unusual code. A missing threat is not proof of security.
- **Python and Node.js only**, like the rest of the platform. Other stacks get a partial model.
- **Matching is by CWE or rule identity.** A scanner finding with no CWE or a different rule name will not confirm a threat.
