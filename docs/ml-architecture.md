# ML scan engines: architecture

SAST and the baseline DAST stage run on CloudSentinel's own trained ML services. **They are the default
engines.** Targets are Python and Node.js apps only. SonarQube and ZAP are **not needed** to run the
pipeline; their adapters remain only as an explicit, **legacy, benchmark-only** opt-in
(`SAST_ENGINE=sonar`, `DAST_ENGINE=zap`).

| Stage | Service | Deployed model | Accuracy and limits |
|---|---|---|---|
| SAST | `ml-sast` on 127.0.0.1:8001 | `ml-sast-v3-ensemble` 3.0.0 | [ml-sast-model-card.md](ml-sast-model-card.md) |
| DAST (baseline) | `ml-dast` on 127.0.0.1:8002 | `ml-dast-lr` 4.0.0 | [ml-dast-model-card.md](ml-dast-model-card.md) |

The model cards are the only source for accuracy numbers. This page describes how the engines are wired.
Sections further down that carry a date (e2e results, v2-v5 rounds) record earlier runs. They keep the
defaults of their time, when SonarQube and ZAP were still the default.

**Comparison with the legacy tools.** These are the only measurements in the repository:

- **SAST vs SonarQube:** none. `services-ml/ml-sast/reports/comparison.json` records that no SonarQube
  results exist for the development apps. No SonarQube comparison was measured on the ml-sast held-out sets.
- **DAST vs ZAP:** offline ZAP comparisons are in `services-ml/ml-dast/reports/zap_comparison*.md`.
  - The v4 final held-out (`zap_comparison_v4_final.md`) is one app (DVPWA) and 8 endpoint-parameters.
    ml-dast − ZAP macro-F1 is +0.125, 95% CI [+0.000, +0.436]. That is too small to show a difference.

## Selection

| Flag | Values | Default | Effect |
|---|---|---|---|
| `SAST_ENGINE` | `ml`, `sonar` (legacy, benchmark only) | `ml` | `POST /api/sast/scan/:projectId` uses `ml-sast` (`ML_SAST_URL`) or SonarQube |
| `DAST_ENGINE` | `ml`, `zap` (legacy, benchmark only) | `ml` | `POST /api/dast/scan/:projectId` (baseline path) uses `ml-dast` (`ML_DAST_URL`) or the ZAP baseline image |

- An unset or blank flag means `ml`. Any other value fails the stage with a clear error.
- **No fallback.** If the ML service is unreachable, times out, returns an HTTP error or an invalid
  response, or its URL is not set, the stage fails. The message names the service and its URL. The
  backend never switches to SonarQube or ZAP on its own.
- SonarQube and ZAP are contacted only when their flag is set explicitly. That includes the SonarQube
  metrics on the SAST results page and report. `SONAR_*` and `ZAP_*` variables are not required otherwise.
- Active DAST (the frozen ZAP active scanner) is separate. It runs only with `DAST_ACTIVE_ENABLED=true`,
  which is off by default.

## Flow

```mermaid
flowchart LR
  O[Orchestrator] -->|POST /api/sast/scan| S[SAST route]
  O -->|POST /api/dast/scan| D[DAST route]
  S -->|default: ml| MS[ml-sast /scan]
  S -.->|SAST_ENGINE=sonar, legacy| SQ[SonarQube]
  D -->|default: ml| MD[ml-dast /scan]
  D -.->|DAST_ENGINE=zap, legacy| Z[ZAP baseline]
  SQ & MS --> P1[persistSastEvidence: scan_history + scan_results]
  Z & MD --> P2[persistCompletedScan: dast_scans + dast_findings]
  P1 & P2 --> G[Gate + governance + UI, unchanged]
```

**SAST (`ml`)**

1. The route creates the `scan_history` row, clones the repository, and calls `runMlSast`.
2. The backend reads `/model-info`. An untrained model is refused (see below).
3. It collects `.py .js .mjs .cjs .jsx .ts .tsx` files. It skips `node_modules`, virtualenvs, build
   output, symlinks, binaries, and files over `ML_SAST_MAX_FILE_BYTES`. Repos over the size limits fail
   instead of being partly scanned.
4. It records `scan_engine='ml'` and `tool_provenance` on the scan row, then posts `{files}` to `/scan`.
5. It validates every finding: the severity scale, that the file is one of the submitted files, the
   line number, the CWE, and the confidence.
6. Each finding becomes a `VULNERABILITY` issue with rule `ml:<rule>:CWE-<n>`. The CWE goes into the
   rule because governance derives SAST references from the rule. The issue is persisted through the
   same transactional `persistSastEvidence` the SonarQube engine uses. The orchestrator gate counts
   `scan_results` exactly as before: CRITICAL and HIGH vulnerabilities block.

**DAST (`ml`)**

1. The backend authorizes the target with the same `authorizeTarget` the ZAP scanner uses: the
   verified staging deployment for pipeline runs, or an owner-configured target for manual runs.
2. It creates a `dast_scans` row with `scan_mode='BASELINE'`.
3. It reads `/model-info`, then posts `{baseUrl, maxPages, maxRequests}` to `/scan`.
4. Findings get the same `fingerprint()` as ZAP findings, are de-duplicated, and are persisted with
   `persistCompletedScan`, which re-verifies the counts and fingerprints.
5. Any failure marks the row `FAILED` with the message in `failure_reason`.

## Provenance

Each ML scan row stores:

- `scan_engine = 'ml'`.
- `tool_provenance`:
  - `tool`: `"<model name> <version> sha256:<SHA-256 of the model file>"`.
  - `model`: name, version, sha256, trainedOn, metrics.
  - Input facts. For SAST: file count, skipped count, and an input digest. For DAST: page and
    request bounds.
- For DAST, `policy_name` and `policy_version` hold the model name and version.

- Every new SAST row is created with `scan_engine` set to `ml` or `sonar`. Legacy ZAP baseline rows keep
  `scan_engine` NULL; their `policy_name` names the ZAP policy.
- Stored scans are never rewritten. A NULL `scan_engine` means the row predates this column and came
  from SonarQube or ZAP.
- The SAST results API (`GET /api/sast/:projectId`) returns `engine: {name, legacy, model}` for the
  latest scan. The DAST API returns `scan_engine`, `policy_name` and `policy_version` on each scan.

Migration: `backend/migrations/023_scan_engine_provenance.sql` (`cd backend && npm run migrate:engines`,
idempotent). **The default engines require it.** Without it, ML scans fail with a message that names
the migration.

Provenance-bound STATIC_HTML executions (`PIPELINE_PROVENANCE_ENABLED`) attest Sonar- and ZAP-specific
evidence: a quality gate and a pinned ZAP image. ML engines refuse those executions with
`ML_ENGINE_PROVENANCE_UNSUPPORTED` rather than attesting something weaker. With ML as the default, such
executions fail unless the legacy adapters are selected explicitly.

## Safety rules

- **Untrained models.**
  - Both services answer with an empty findings list and `status: "untrained"`. They never
    invent detections.
  - The backend refuses to complete a scan with an untrained model (`ML_MODEL_UNTRAINED`), because
    an empty result would pass every gate.
  - `ML_ALLOW_UNTRAINED=true` allows it, for plumbing tests only.
- **Unreachable or slow service.**
  - Every call has a timeout: `ML_SAST_TIMEOUT_MS` and `ML_DAST_TIMEOUT_MS`, both 1,800 s by default.
    ml-sast v3 runs CodeBERT on CPU; see the model card for scan time per function.
  - On failure the stage fails with the service URL and the cause, for example
    `ML SAST service at http://127.0.0.1:8001 is unreachable (ECONNREFUSED). Start the service; the
    stage does not fall back to another engine.` The orchestrator retries a failed stage once after
    60 s, as it does for every stage. It then marks the pipeline `STAGE_FAILED`.
- **The ML DAST service scans whatever it is given.** Keep it reachable only from the backend.

## Legacy engines (benchmark only)

Kept, so the old engines can be benchmarked against the ML engines. Each runs only when selected explicitly:

| Selected by | Code kept | Needs |
|---|---|---|
| `SAST_ENGINE=sonar` | `backend/routes/sast/{config,pipeline,metrics}.js` (Sonar parts), `backend/services/sonar*.js` | SonarQube server, `sonar-scanner`, `SONAR_HOST`, `SONAR_TOKEN` |
| `DAST_ENGINE=zap` | `backend/services/dastBaselineScanner.js` | Docker and the ZAP baseline image (`ZAP_IMAGE`) |
| `DAST_ACTIVE_ENABLED=true` | the frozen active-DAST subsystem (`backend/services/{active*,zap*,module2ActiveDast}.js`, tag `legacy-zap-dast`) | ZAP image, commissioning setup |

None of these runs by default, and nothing in the default path starts or checks a SonarQube server or a
ZAP container.

## Services

`services-ml/ml-sast` and `services-ml/ml-dast` are FastAPI apps. Each has `GET /health`,
`GET /model-info` and `POST /scan`.

- A model is a joblib artifact mounted at `MODEL_PATH`, with metadata JSON next to it. Its interface
  is described in each service README.
- Model files are never committed; `.gitignore` blocks common model formats.
- Training code belongs in `/ml`.

## Running locally

```bash
cd services-ml/ml-sast && pip install -r requirements.txt && uvicorn app:app --port 8001
cd services-ml/ml-dast && pip install -r requirements.txt && uvicorn app:app --port 8002
cd backend && npm run migrate:engines
# backend/.env: ML_SAST_URL=http://127.0.0.1:8001 ML_DAST_URL=http://127.0.0.1:8002 (SAST_ENGINE/DAST_ENGINE default to ml)
```

Tests: `cd backend && npm run test:ml`, and `pytest` in each service directory.

### Pipeline with `SAST_ENGINE=ml` on the e2e fixtures

The trained model files are gitignored. Before you start, copy `model.joblib` and `model.json` from a
training run (`services-ml/ml-sast/models/release_v2/`, built by `scripts/package_v2.py`) into that
same folder in your checkout. Alternatively, point `ML_SAST_MODEL_DIR` at the folder that holds them.

```bash
scripts/run-ml-sast.sh                     # ml-sast on 127.0.0.1:8001 with the v2 model; creates the venv on first run
curl -s localhost:8001/model-info          # expect status "trained", ml-sast-hybrid 2.0.0

# Backend with the ML engine. Variables set in the shell override backend/.env.
# PORT also sets the URL the orchestrator uses to call its own stage endpoints.
cd backend && SAST_ENGINE=ml ML_SAST_URL=http://127.0.0.1:8001 PORT=3100 node server.js &
cd .. && E2E_API=http://127.0.0.1:3100 node scripts/e2e-smoke.js python-clean node
```

`e2e-smoke.js` reads its login and the fixture repository URLs from `~/.cloudsentinel-e2e.env`. The
app keys are `python`, `node` and `python-clean`.

Result on 2026-11-20 (ml-sast-hybrid 2.0.0, SHA-256 `00fe69cf…`, Minikube off):

| Fixture | SAST (ML) | Gate |
|---|---|---|
| python-clean | 0 findings | Passed SAST, Dependency (1 low) and IaC. The run then stopped at Deploy because Minikube was off (`kubectl create namespace` failed), so Image and DAST did not run |
| node-express | 3 findings, all true: hardcoded secret, line 7 (**rule-based** detector, `.rule`); SQL injection in `GET /users` (ML); XSS in `GET /search` (ML) | Blocked at SAST (CRITICAL) |

This was a single check. The model was not tuned for these fixtures.

## Running the full ML pipeline

**One command (current deployment).** `scripts/start-stack.sh` starts, in order:

1. Minikube (profile `minikube`);
2. ml-sast v3 on 8001, with CodeBERT from the local Hugging Face cache and no network access;
3. ml-dast v4 on 8002, with the allowlist taken from `minikube ip`;
4. the backend on 3000 (`nohup npm start > ~/backend.log`).

It skips anything already running with the right model. `--restart` restarts the three services. `--status` changes
nothing: it reports what runs, the resolved paths, and whether a start would pass its checks.

**Before starting, it checks:**
- Docker and PostgreSQL are running;
- the model files, venvs and CodeBERT cache exist;
- the backend's dependencies are installed;
- the backend `.env`, read key by key and never printed:
  - `SAST_ENGINE`/`DAST_ENGINE` are unset or `ml`;
  - `ML_SAST_TIMEOUT_MS` is unset or at least 1,800,000;
  - `ML_SAST_URL`/`ML_DAST_URL` point at 8001/8002.

**Paths.**
- Code comes from the checkout the script is in, so the script works from any clone or worktree.
- Model files, Python venvs and the backend `.env` are gitignored and machine-specific. They default to the same
  checkout and are usually set in `~/.cloudsentinel-stack.env` (template: `scripts/start-stack.env.example`;
  parsed, never executed).
- Environment variables (`CS_SAST_MODEL_DIR`, `CS_SAST_VENV`, `CS_DAST_MODEL_DIR`, `CS_DAST_VENV`, `CS_BACKEND_DIR`,
  `CS_BACKEND_ENV`, `CS_HF_HOME`, …) override the file.
- Service logs go to `~/cs-logs/`.

This runs both ML engines (`SAST_ENGINE=ml`, `DAST_ENGINE=ml`) through deploy to Minikube and DAST
against the staging app. Start Minikube first (`minikube start`). If the ml-dast lab is running, stop
it to free RAM (`cd services-ml/ml-dast/lab && docker compose down`).

**Model files.** These are gitignored, so copy them in from a training run:

| Service | Folder | Built by |
|---|---|---|
| ml-sast | `services-ml/ml-sast/models/release_v2/model.{joblib,json}` | `services-ml/ml-sast/scripts/package_v2.py` |
| ml-dast | `services-ml/ml-dast/models/release/model.{joblib,json}` | `services-ml/ml-dast/scripts/train_final.py` |

**Target allowlist.** ml-dast refuses every target outside its allowlist with HTTP 400, before
sending any traffic. The pipeline's DAST target is the authorized staging URL,
`http://<minikube ip>:<NodePort>`. Kubernetes assigns that NodePort when it deploys, so no fixed port
can be allowed in advance. `scripts/run-ml-dast.sh` (default `--minikube`) therefore sets:

- `ML_DAST_ALLOWED_HOSTS` to exactly `minikube ip`;
- `ML_DAST_ALLOWED_PORTS` to the cluster's NodePort range, read from kube-apiserver
  `--service-node-port-range` (default 30000-32767).

Nothing else is allowed, not even localhost, the API server port or other hosts. The backend still
authorizes the exact staging URL first. Set the two variables by hand to narrow them further.

**Reachability: host process.** Docker runs natively in WSL here, so the Minikube bridge
(192.168.49.0/24) is a local interface. A host process reaches `http://<minikube ip>:<NodePort>`
directly. A containerized ml-dast would need `--network minikube` instead.

```bash
scripts/run-ml-sast.sh &                   # 127.0.0.1:8001, ml-sast-hybrid 2.0.0
scripts/run-ml-dast.sh --minikube &        # 127.0.0.1:8002, ml-dast-lr 1.0.0, allow <minikube ip>:30000-32767
cd backend && PORT=3100 SAST_ENGINE=ml DAST_ENGINE=ml \
  ML_SAST_URL=http://127.0.0.1:8001 ML_DAST_URL=http://127.0.0.1:8002 node server.js &
cd .. && E2E_API=http://127.0.0.1:3100 node scripts/e2e-smoke.js node python-clean
```

Optional env:

| Variable | Default | Meaning |
|---|---|---|
| `ML_DAST_MAX_PAGES` | 50 | Per-scan page budget the backend passes |
| `ML_DAST_MAX_REQUESTS` | 500 | Per-scan request budget the backend passes |
| `ML_DAST_SEED_PATHS` | unset | Comma-separated extra crawl start paths on the staging target, e.g. `/users?name=alice,/search?q=test` (see [DAST demo](#dast-demo)) |
| `ML_DAST_OPENAPI_URL` | unset | Path (or same-origin URL) of an OpenAPI/Swagger JSON document on the staging target, e.g. `/openapi.json` |
| `ML_SAST_VENV`, `ML_DAST_VENV` | – | Reuse existing venvs |
| `DAST_ACTIVE_ENABLED` | unset | Leave unset: Active DAST is the frozen ZAP active scanner and is not part of this run |

### e2e results (2026-11-20)

Engines: ml-sast-hybrid 2.0.0 (`00fe69cf…`) and ml-dast-lr 1.0.0 (`ce04524f…`); both SHA-256 values
were recorded as scan provenance. Minikube was at 192.168.49.2.

| Stage | node-express (vulnerable) | python-clean |
|---|---|---|
| SAST (ML) | 3 s: C1 H2. All 3 true: hardcoded secret (**rule-based**), SQLi `GET /users`, XSS `GET /search` | 2 s: 0 findings |
| Dependency | not run | 20 s: L1 (3 packages) |
| IaC | not run | 11 s: 0 |
| Image | not run | 22 s: H48 M110 L67. Not a blocking stage: the orchestrator gates only SAST, Dependency and IaC |
| Deploy | not run | success, `http://192.168.49.2:32707` |
| DAST (ML) | not run | 0.1 s, 0 findings. **Nothing to test**: 1 page crawled, 0 injection points, 1 request |
| **Gate** | **Blocked at SAST** (CRITICAL), 3 s | **Passed**, pipeline COMPLETED in 372 s |

**What works:**
- Both ML engines run inside the real pipeline.
- The clean app passes, and the vulnerable fixture is blocked at SAST with only true findings.
- The ml-dast allowlist accepts the staging NodePort and nothing else.

**What doesn't:**
- **The DAST stage is vacuous on these fixtures.** Both apps answer `/` with JSON and contain no links
  or forms, so the ml-dast crawler finds no injection points.
- I also ran the same detector, outside the pipeline, against the older node-express staging
  deployment (NodePort 31344): 1 page, 0 points, 0 findings. Its `/users?name` SQLi and `/search?q` XSS
  are unreachable without seed URLs or an API description.
- This is the crawler limitation documented in the ml-dast model card. Neither model was tuned for
  these fixtures.

## DAST demo

The goal: show the ML DAST stage finding real issues on a staging app. Two pieces make that possible:

- **Crawl seeds.** ml-dast `/scan` accepts `seedPaths` and `openapiUrl` (see
  `services-ml/ml-dast/README.md`). The backend sends them from `ML_DAST_SEED_PATHS` and
  `ML_DAST_OPENAPI_URL`. Projects have no per-project scan settings field, so seeds apply per
  backend instance.
  - Both the backend and ml-dast resolve every seed against the authorized staging URL. A seed on
    any other origin is refused before any traffic.
  - The seeds and ml-dast's crawl coverage (`pages`, `points_found`, `points_probed`, `requests`)
    are stored in `dast_scans.tool_provenance`.
- **Demo target** `demo/forms-app/`, mirrored at the public repo
  https://github.com/hammad0-dev/cloudsentinel-demo-forms. It is a Flask catalogue whose endpoints
  are all linked from HTML:

  | Endpoint | Input | Ground truth |
  |---|---|---|
  | `GET /search` | `q` | SQL injection (CWE-89) |
  | `GET /search-safe` | `q` | safe |
  | `POST /feedback` | `name` | reflected XSS (CWE-79) |
  | `POST /feedback` | `message` | safe (not echoed) |
  | `POST /feedback-safe` | `name`, `message` | safe |

  It ships a non-root Dockerfile and hardened `k8s/` manifests. `k8s/.appname` names the
  Deployment for the deploy stage.

**Commands.** These assume the services from [Running the full ML pipeline](#running-the-full-ml-pipeline).

```bash
# 1. Pipeline run (fixture "demo-forms"; repo URL defaults to the public mirror, override with E2E_DEMO_FORMS_REPO)
E2E_API=http://127.0.0.1:3100 node scripts/e2e-smoke.js demo-forms

# 2. DAST on the same app outside the pipeline (used here because SAST blocks the pipeline first)
cd demo/forms-app && docker build -t demo-forms:0.1.0 . && minikube image load demo-forms:0.1.0
kubectl create namespace cs-dast-demo && kubectl -n cs-dast-demo create serviceaccount cloudsentinel-app
kubectl -n cs-dast-demo apply -f k8s/ && kubectl -n cs-dast-demo rollout status deployment/demo-forms
URL=http://$(minikube ip):$(kubectl -n cs-dast-demo get svc demo-forms -o jsonpath='{.spec.ports[0].nodePort}')
#    then set it as the project's DAST target and scan through the backend (owner-configured target):
#    PATCH /api/dast/target/<projectId> {"target_url": "$URL"};  POST /api/dast/scan/<projectId>
# 3. Seeds for an app the crawler cannot see (JSON root), directly against ml-dast:
curl -s -X POST 127.0.0.1:8002/scan -H 'content-type: application/json' \
  -d '{"baseUrl":"http://192.168.49.2:31344","seedPaths":["/users?name=alice","/search?q=test"]}'
# cleanup: kubectl delete namespace cs-dast-demo
```

**Expected output.**
- Step 1 ends with `Gate: BLOCKED — CRITICAL security vulnerability found in SAST stage`, followed
  by the SAST rows.
- Step 2 returns `{"success":true,…,"summary":{"total":3,"high":3,…},"coverage":{"pages":7,"points_found":6,…}}`.

### Demo results (2026-11-20)

Engines: ml-sast-hybrid 2.0.0 and ml-dast-lr 1.0.0 (`ce04524f…`), threshold 0.9. No seeds were set
for the demo app. Nothing was tuned to it; the app was written before it was scanned and was not
changed afterwards.

**Pipeline** (project 27, execution 79): **blocked at SAST** in 3 s. It was not deployed, so the
pipeline's DAST stage did not run. That is the gate working as designed: a CRITICAL SAST finding
stops the pipeline before deploy.

| SAST (ML) finding | Line (function) | Verdict |
|---|---|---|
| CRITICAL SQL injection | 92 `search` | **true** |
| HIGH XSS | 110 `feedback` | **true** |
| HIGH XSS | 69 `page` (layout renders `body \| safe`) | true sink, shared by every page; debatable |
| CRITICAL SQL injection | 50 `init_db` (constant DDL, parameterized `executemany`) | false alarm |
| CRITICAL SQL injection | 101 `search_safe` (parameterized) | false alarm |
| HIGH XSS | 73 `product_table` (autoescaped template) | false alarm |
| HIGH XSS | 84 `index` (static HTML) | false alarm |
| HIGH XSS | 119 `feedback_safe` (autoescaped template) | false alarm |

ML SAST reports per function. It found both real bugs but also flagged both safe twins and three
other functions: 5 of 8 findings are false alarms.

**ML DAST outside the pipeline.** Same image and manifests, deployed to namespace `cs-dast-demo` at
`http://192.168.49.2:31989`. The scan ran through the backend runner (`dast_scans` 31,
`owner_configured_target`) with the pipeline budgets (50 pages, 500 requests). It took **14.9 s**:
7 pages, 6 injection points, 289 requests.

| Endpoint, parameter | Ground truth | ML DAST | Result |
|---|---|---|---|
| `GET /search` `q` | SQLi | HIGH CWE-89, payload `test') OR 1=2-- -`, evidence "status 500 (baseline 200)" | **true finding** |
| `POST /feedback` `name` | XSS | HIGH CWE-79, `'><svg onload=…>` reflected unencoded | **true finding** |
| `POST /feedback-safe` `name` | safe | HIGH CWE-79, payload `javascript:cs…()` "reflected unencoded" in text context | **false alarm** |
| `GET /search-safe` `q` | safe | none | true negative |
| `POST /feedback` `message`, `POST /feedback-safe` `message` | safe | none | true negatives |

The scan found both real vulnerabilities, missed nothing, and raised 1 false alarm in 3 findings.
The false alarm is a payload with no HTML special characters: escaping leaves it unchanged, so it
looks "reflected unencoded" even though it is harmless in a text context.

**Seeds on a real staging app.** This was a direct ml-dast call against the node-express staging
app (NodePort 31344), whose `/` returns JSON:

| Seeds | Coverage | Findings |
|---|---|---|
| none | 1 page, 0 points, 1 request | none (nothing tested) |
| `/users?name=alice`, `/search?q=test` | 3 pages, 2 points, 97 requests, 4.8 s | CWE-89 `GET /users` `name` (0.9995), CWE-79 `GET /search` `q` (0.9993), both true and matching that app's SAST findings |
| `http://example.com/x` | none | HTTP 400 `target refused: host 'example.com' is not in the allowlist`, no traffic |

## ML DAST v2: more classes (rules) and the error-analysis model

`ml-dast-lr` 2.0.0 (`services-ml/ml-dast/models/release_v2/`, gitignored) keeps the ML part for SQL
injection and reflected XSS and adds **deterministic rules, not machine learning**, for OS command
injection (CWE-78), path traversal (CWE-22), open redirect (CWE-601), and passive checks (CSP,
`nosniff`, framing, session cookie HttpOnly/SameSite, CORS). Details and every number are in
[`docs/ml-dast-model-card.md`](ml-dast-model-card.md); the rules are in
`services-ml/ml-dast/dastml/rules.py`.

**Run it** (same pipeline as above; only the model directory changes):

```bash
ML_DAST_MODEL_DIR=services-ml/ml-dast/models/release_v2 scripts/run-ml-dast.sh --minikube &
cd backend && PORT=3100 SAST_ENGINE=ml DAST_ENGINE=ml ML_SAST_URL=http://127.0.0.1:8001 ML_DAST_URL=http://127.0.0.1:8002 node server.js &
cd .. && E2E_API=http://127.0.0.1:3100 node scripts/e2e-smoke.js node python-clean demo-forms
```

**How the backend handles the new classes:**
- **Storage:** findings arrive in the same `dast_findings` contract, under `alert`, `attack_type`, `cwe_id`
  and `severity`.
- **Labels:** rule findings start `response_details` with `[rule-based`; passive findings have `attack_type`
  `passive_*`.
- **Governance:** CWE-78/22/601 normalize as DAST `VULNERABILITY` (OWASP A03 and A01 from the existing
  registry). Passive checks normalize as `MISCONFIGURATION` with LOW or INFO severity, so they never count
  as verified vulnerabilities.
- **Gate:** the DAST gate (`backend/services/dastGate.js`, after the DAST stage) blocks the run on a **confirmed
  active** finding at HIGH or CRITICAL: SQL injection (CWE-89), reflected and stored XSS (CWE-79), command
  injection (CWE-78), path traversal (CWE-22), open redirect (CWE-601, reported as MEDIUM, so it blocks only with
  `DAST_GATE_SEVERITIES=CRITICAL,HIGH,MEDIUM`). Passive header and cookie checks, the CSRF heuristic and the
  "DAST coverage incomplete" notices never block. `DAST_GATE=off` disables it. Before 2026-12-06 no gate read DAST
  findings (run #141 stored five HIGH findings and went on to Promote); `backend/test/dast-gate.test.js` pins the
  current rule, and `ml-engines.test.js` pins that the static-stage gate (`checkCriticalFindings`) does not read them.

| Env | Default | Meaning |
|---|---|---|
| `ML_DAST_MODEL_DIR` | `services-ml/ml-dast/models/release` (v1) | Point at `models/release_v2` for v2 |
| `ML_DAST_SEED_PATHS`, `ML_DAST_OPENAPI_URL` | unset | Crawl seeds (see DAST demo); they pass the same guards |
| `ML_ALLOW_UNTRAINED` | unset | The backend still refuses an untrained model unless set |

**Results summary.** Full tables are in the model card.

| Evaluation | Result |
|---|---|
| Leave-one-app-out, ML (7 groups, 111 endpoint-params) | 0.827 [0.744, 0.894]: SQLi F1 0.90 [0.80, 0.98], XSS F1 0.71 [0.54, 0.85] |
| Same 78 endpoint-params, v1 → v2 | 0.858 → 0.831, −0.031 [−0.128, +0.066]: not significant; third-party −0.234 [−0.390, −0.089] |
| ZAP on the same endpoint-params (ML classes) | ZAP 0.937 vs 0.827: ZAP significantly better (−0.112 [−0.202, −0.028]) |
| Rules on training apps | CWE-78 2 of 3, CWE-22 3 of 4, CWE-601 3 of 4, 0 false alarms; passive 23 of 23 instances, 0 false alarms |
| New frozen held-out DSVW (once) | ML 0.608 [0.368, 1.000]: XSS 2 of 2, SQLi **0 of 3**; rules 3 of 3; passive 5 of 5 |

### e2e with the v2 model (2026-11-21)

Engines: ml-sast-hybrid 2.0.0 and ml-dast-lr **2.0.0** (`5dc397d0b6c4…`, threshold 0.9). Executions 80 to 82.

| Stage | node-express (vulnerable) | python-clean | demo-forms (vulnerable) |
|---|---|---|---|
| SAST (ML) | 3 s: C1 H2 | 2 s: 0 | 2 s: C3 H5 |
| Dependency / IaC | not run | 12 s L1 / 4 s 0 | not run |
| Image | not run | 7 s: H48 M110 L67 (not gating) | not run |
| Deploy | not run | success, `http://192.168.49.2:32707` | not run |
| DAST (ML v2) | not run | 1 finding: **INFORMATIONAL** `X-Content-Type-Options Header Missing` (passive rule). Crawl: 1 page, 0 injection points, 3 requests | not run |
| **Gate** | **Blocked at SAST** (CRITICAL) | **Passed**, COMPLETED in 78 s | **Blocked at SAST** (CRITICAL) |

**What this shows:**
- The clean fixture still passes every stage. The vulnerable fixtures are still blocked.
- The new passive finding is stored, normalized as a LOW/INFO misconfiguration, and does not gate.
- Only `nosniff` fires on python-clean, because the HTML-only checks (CSP, framing) do not apply to its
  JSON root.
- The DAST stage still finds no injection points on the JSON fixtures without seeds, as in the earlier e2e.


## ML DAST v3: targeted SQLi/XSS round, stored XSS, CSRF heuristic

`ml-dast-lr` 3.0.0 (`services-ml/ml-dast/models/release_v3/`, gitignored) is **packaged separately and is not the
model in use**. The rule, fixed before the held-out app was scored, required v3 to beat v2 on the new frozen held-out
app SirAppSec. It did not: 0.652 against 0.718 on the same records, a difference that is not significant. In
leave-one-app-out it is significantly better than v2. **v2 (`models/release_v2`) stays the ml-dast model in use, and
ZAP stays the default DAST engine.** Details and every number: [`docs/ml-dast-model-card.md`](ml-dast-model-card.md).

**What v3 adds:**
- **Features:** XSS evidence counts only for rendered HTML, judged per context where the reflection starts. Script
  breakouts must match the enclosing JS string. The app-prior features (page length, content type) are dropped.
  The threshold grid goes up to 0.95.
- **Data:** own-app `/v3` twins (SQL errors as text/plain or JSON, parity-only and ORDER BY SQLi, safe error
  answers, XSS contexts), VAmPI, node-api-goat, and DSVW as training data.
- **Rules:**
  - **Stored XSS (HIGH):** a marker is written to POST/PUT form and JSON fields, and the crawled pages are
    re-fetched. It runs only through the guarded client; `ML_DAST_STORED_XSS=0` turns it off.
  - **CSRF heuristic (LOW, confidence 0.5):** a tokenless POST form while the session cookie has no SameSite.

**How the backend handles the new classes:**
- `stored_xss` normalizes as a DAST `VULNERABILITY` (HIGH, CWE-79, OWASP A03), like reflected XSS.
- `csrf_heuristic` normalizes as a LOW `HOTSPOT_REVIEW`, so it is not an unresolved vulnerability in compliance.
- Passive and heuristic findings are clamped to LOW/INFO whatever severity arrives.
- The DAST gate reads the stored findings of the run: confirmed active findings at HIGH/CRITICAL (stored XSS included) block; passive and heuristic rows never do (`backend/test/dast-gate.test.js`).
- The DAST results table tags rule, stored, passive and heuristic findings.

| Env | Default | Meaning |
|---|---|---|
| `ML_DAST_MODEL_DIR` | `models/release` (v1 directory) | Set `models/release_v2` (in use) or `models/release_v3` (opt-in). Use an absolute path: `run-ml-dast.sh` changes directory |
| `ML_DAST_STORED_XSS` | `1` | `0` disables the stored-XSS write pass (v3 detectors only) |

| Evaluation | v2 | v3 |
|---|---|---|
| Leave-one-app-out, same 111 endpoint-params | 0.827 [0.744, 0.894] | 0.933 [0.874, 0.976]: significantly better |
| Leave-one-app-out, enlarged set (169) | 0.808 [0.745, 0.864] | 0.863 [0.805, 0.914]: significantly better |
| Frozen held-out SirAppSec (once, same records) | **0.718** [0.525, 0.938] | 0.652 [0.502, 0.879]; v3 − v2 = −0.047 [−0.277, +0.169] |
| vs ZAP, training apps | ZAP significantly better | not significant (−0.042 [−0.113, +0.027]) |

### e2e with this branch (2026-11-21, v2 model in use)

Engines: ml-sast-hybrid 2.0.0 and ml-dast-lr 2.0.0 (`5dc397d0b6c4…`), on this branch's service and backend code.
Executions 86 to 88.

| Stage | node-express (vulnerable) | python-clean | demo-forms (vulnerable) |
|---|---|---|---|
| SAST (ML) | C1 H2 | 0 | C3 H5 |
| Dependency / IaC | not run | 3 s L1 / 10 s 0 | not run |
| Image | not run | H48 M110 L67 (not gating) | not run |
| Deploy | not run | success, `http://192.168.49.2:32707` | not run |
| DAST (ML) | not run | 1 INFO passive finding (`nosniff`); crawl 1 page, 0 injection points | not run |
| **Gate** | **Blocked at SAST** | **Passed**, COMPLETED in 151 s | **Blocked at SAST** |

**Not run:** the vulnerable `python` fixture of `e2e-smoke.js`. No repository is configured for it (`E2E_PYTHON_REPO`
is unset), and no earlier e2e ran it either; demo-forms is the vulnerable Python fixture.

**One failed attempt, disclosed.** An earlier attempt (executions 83 to 85) failed for an infrastructure reason. My
ml-dast restart had not come up, so python-clean's DAST stage got ECONNREFUSED and the gate blocked it. Re-run after
restarting the service: the results above.


## ML DAST v4: BenchmarkPython training data, DVPWA held-out, v2 stays deployed

`ml-dast-lr` 4.0.0 (`services-ml/ml-dast/models/release_v4/`, gitignored) is **packaged separately and not deployed**.
The engine on port 8002 kept serving v2 throughout. The rule, fixed before the held-out scan, required v4 to beat
v2 on the new frozen held-out app DVPWA, and they tied (1.000 each). The unauthenticated crawl reached only
8 endpoint-params there, because DVPWA renders its vulnerable forms only after login, so the held-out comparison is
uninformative. Details: [`docs/ml-dast-model-card.md`](ml-dast-model-card.md), plan: [`docs/ml-dast-v4-plan.md`](ml-dast-v4-plan.md).

| Evaluation | v2 (deployed) | v4 |
|---|---|---|
| Leave-one-app-out, same 111 endpoint-params | 0.827 | **0.970**: v2 − v4 −0.146 [−0.225, −0.076] |
| Leave-one-app-out, enlarged real set (169) | 0.836 | **0.933** [0.887, 0.969] |
| BenchmarkPython, in-benchmark only (80) | 0.812 | 1.000 (says nothing about real apps) |
| DVPWA held-out (once, 8 endpoint-params reached) | 1.000 | 1.000 (v3 also 1.000) |
| vs ZAP, real training apps (157) | ZAP significantly better (v2 run) | +0.020 [−0.037, +0.081], not significant |

**Integration:** no backend or UI change. v4 emits the same finding types as v3, and the engine flags, guards and
refusal of untrained models are unchanged. `tests/test_v2_compat_v4.py` pins the deployed v2 model's features and
scores.

### e2e with this branch (2026-11-21, v2 deployed)

Engines: ml-sast-hybrid 2.0.0 and ml-dast-lr 2.0.0 (`5dc397d0b6c4…`). Executions 89 to 91.

| Fixture | Result |
|---|---|
| node-express (vulnerable) | **blocked at SAST** (CRITICAL) |
| python-clean | **passed every stage**, COMPLETED in 108 s. DAST: 1 INFO passive finding (`nosniff`), not gating |
| demo-forms (vulnerable) | **blocked at SAST** (CRITICAL) |

**Not run:** the vulnerable `python` fixture, because no repository is configured (`E2E_PYTHON_REPO`, as in v3).


## ML DAST v5: authenticated scanning, dvws-node held-out, v4 deployed

**What v5 changed:**
- **Scanner:** it can log in. `dastml/auth.py` adds the login, one shared session, re-login on expiry and the
  destructive-action skip list. `/scan` takes an optional `auth` object, which never carries credentials.
- **Unchanged:** features, models and thresholds.

**Deployed now: v4.** Port 8002 serves `ml-dast-lr` 4.0.0 (`7a306aca5b07cf03…`).
- **Held-out:** on dvws-node it beat v2 under the rule pre-registered in
  `services-ml/ml-dast/reports/final_preregistration_v5.json`: macro-F1 0.918 against 0.853, the same 3 of 3 SQLi
  found, 1 false alarm against 2, 100% coverage.
- **Evidence:** one small app, weak evidence.
- **Details:** [`docs/ml-dast-model-card.md`](ml-dast-model-card.md), plan:
  [`docs/ml-dast-auth-plan.md`](ml-dast-auth-plan.md), how-to: [`docs/ml-dast-auth-howto.md`](ml-dast-auth-howto.md),
  final report: [`docs/ml-dast-auth-final-report.md`](ml-dast-auth-final-report.md).

**Backend:** no change. The pipeline still sends unauthenticated scans. Authenticated pipeline scans need
per-project credential storage with its own security design (how-to, section 5).

### Restart and rollback (port 8002)

Run from the repository root (`~/cs-dast` in WSL). The allowlist is the Minikube node and its NodePort range, as
before.

```bash
# stop whatever serves 8002 (only the uvicorn process started by run-ml-dast.sh)
pkill -f 'uvicorn app:app --host 127.0.0.1 --port 8002'

# start v4 (the deployed model)
ML_DAST_MODEL_DIR=$PWD/services-ml/ml-dast/models/release_v4 ML_DAST_PORT=8002 \
ML_DAST_ALLOWED_HOSTS=192.168.49.2 ML_DAST_ALLOWED_PORTS=30000-32767 \
  setsid nohup scripts/run-ml-dast.sh > services-ml/ml-dast/logs/ml-dast-8002.log 2>&1 < /dev/null &

# ROLLBACK to v2: the same, with release_v2
pkill -f 'uvicorn app:app --host 127.0.0.1 --port 8002'
ML_DAST_MODEL_DIR=$PWD/services-ml/ml-dast/models/release_v2 ML_DAST_PORT=8002 \
ML_DAST_ALLOWED_HOSTS=192.168.49.2 ML_DAST_ALLOWED_PORTS=30000-32767 \
  setsid nohup scripts/run-ml-dast.sh > services-ml/ml-dast/logs/ml-dast-8002.log 2>&1 < /dev/null &

# check
curl -s http://127.0.0.1:8002/model-info   # v4: version 4.0.0, sha256 7a306aca…; v2: 2.0.0, 5dc397d0…
```

**Notes:**
- `ML_DAST_MODEL_DIR` must be absolute, because `run-ml-dast.sh` changes directory.
- `models/release_v4/model.json` keeps `"default": false`, because files under `models/` are never rewritten.

### e2e with this branch

| Run | Engines | Executions | node-express | python-clean | demo-forms |
|---|---|---|---|---|---|
| v4 candidate on 8003 (before the switch) | ml-sast-hybrid 2.0.0, ml-dast-lr 4.0.0 | 96-98 | blocked at SAST | **passed every stage** (37 s; 1 INFO passive finding) | blocked at SAST |
| v4 deployed on 8002 (after the switch) | ml-sast-hybrid 2.0.0, ml-dast-lr 4.0.0 | 99-101 | blocked at SAST | **passed every stage** (33 s; 1 INFO passive finding) | blocked at SAST |

**Not run:** the vulnerable `python` fixture, because no repository is configured (`E2E_PYTHON_REPO`, as in v3 and
v4).
