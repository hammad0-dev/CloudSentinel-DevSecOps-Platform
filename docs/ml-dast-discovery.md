# ml-dast v6: endpoint discovery, budget plan and safe scanning

No retraining, no model change. v6 changes how the scan spends its requests and what it refuses to send. The model file,
its threshold and the training data are untouched; the pickled detector runs the new `scan()` code after an ml-dast restart.

## Why (run #141, project "dast", PHP test app)

The run did **not** miss everything: it reported 5 HIGH findings (reflected XSS in `/search.php`, `/user.php` and the guestbook form,
path traversal in `/file.php`, command injection in `/lookup.php`). It stopped with `max_requests=500 reached` after probing 5 of 8
discovered points (`points_found: 8, points_probed: 5`). That left out:

| Missed | Cause |
|---|---|
| open redirect `/go.php?next=` | the point came last and was never probed |
| stored XSS, CSRF heuristic, passive checks | these passes only run when the scan was not stopped |
| SQL injection `/user.php?id=` (reported as XSS only) | the model scores it 0.938, its threshold is 0.995 |

Probing cost about 75 requests per point (65 payloads plus baselines and repeats), and a POST that answers with a redirect cost
twice that, so 500 requests covered about 5 points. The same detector with a large budget found 15 results, so the crawler, the forms,
the stored-XSS pass and the rule probes were already there; the budget, the safety list and the SQL case were the gaps.

## What the scan does now

| Step | Behaviour |
|---|---|
| Discovery | same-origin BFS from the staging URL (`maxDepth`, default 3; `maxPages`, default 50); links with query parameters, GET and POST forms (action, method, fields); numeric path segments. Also `sitemap.xml`, `robots.txt` (same-origin URLs only) and `/openapi.json`, `/swagger.json`, `/v3/api-docs` (5 GET requests, counted in the budget; `ML_DAST_WELL_KNOWN=0` disables). Configured seeds (`seedPaths`, `openapiUrl`, backend `ML_DAST_SEED_PATHS`, `ML_DAST_OPENAPI_URL`) work as before |
| Probes | every discovered parameter goes through the ML probes (CWE-89, 79) and the rule probes (78, 22, 601); new rule: error-based SQL injection (CWE-89, below) |
| Budget plan | after the crawl the scan holds back what the stored-XSS, CSRF and passive passes need (at most 40% of the budget), orders the points breadth first (one parameter of every endpoint before a second parameter of any), and gives each point the full payload list when its share allows, otherwise a reduced list (`lite_payloads`: no time-based payloads, one pair of each boolean family; 20 requests instead of 74). The cost per method is measured (a POST/redirect/GET costs two) |
| Stored XSS | a unique marker is POSTed through each form field and the crawled pages are re-fetched; reported only if it comes back unescaped. Never PUT |
| CSRF | heuristic LOW finding for a POST form without a token field when the session cookie has no SameSite |
| Coverage | `coverage` lists pages, points found / probed / unprobed (with the reason), reduced-probe count, requests, held-back share, seconds, refused links and forms. When anything was not tested, or nothing was found to test, an INFORMATIONAL finding "DAST coverage incomplete" says so: a partial scan no longer looks clean |

### Error-based SQL rule

At least two different syntax-breaking payloads (quote, doubled quote, dangling keyword) must make the response carry database error text
(SQLite, MySQL, PostgreSQL, SQL Server, Oracle signatures) that neither baseline request nor the marker request contains. It reports
CWE-89 HIGH with `[rule-based]` evidence and `confidence 1.0`, never twice for a parameter the model already reported, and not when the
command-injection rule explains the same error. The model's score and threshold are not touched.

## Safety rules (every scan, authenticated or not)

| Rule | Where |
|---|---|
| Only the staging URL the backend authorizes (verified Minikube staging deployment of that pipeline run) can be scanned; the running ml-dast allows only the Minikube node IP and the NodePort range (`scripts/run-ml-dast.sh`). The EKS load balancer, any other host or port is refused before a request is sent | `dastml/guards.py` `TargetPolicy.origin_of`, `backend/services/dastBaselineScanner.js` `authorizeTarget` |
| Same origin only; an off-origin redirect is reported from its `Location` header and never fetched | `GuardedClient._request` |
| A URL, query/body parameter, form action, button text, field name or field default value that names a destructive or session action (delete, remove, clear, logout, signout, reset, drop, ...) is never requested or submitted. A form that fails is not sent at all, not even with baseline values; the CSRF heuristic still reads it | `dastml/safety.py`, `crawl.py`, `guards.py` |
| DELETE, PUT and PATCH are never sent (POST only to crawled forms) | `GuardedClient.request` |
| Caps: total requests (`maxRequests`, backend default 1000), per endpoint (`maxRequestsPerEndpoint`, default 400, counted per phase), wall clock (`maxSeconds`, default 300), rate (`ML_DAST_RATE_PER_SEC`, 20) | `TargetPolicy`, `GuardedClient._throttle` |

`ML_DAST_SAFE_CRAWL=off` disables only the URL/form deny list (for lab apps whose vulnerable routes have such names); the method block and the
allowlist stay. The authenticated scan keeps its wider list (`dastml/auth.py`) on top.

## The DAST gate (added with v6)

Run #141 stored five HIGH findings and went on to Promote because **no gate read DAST findings** (a documented design that a test pinned). The gate
(`backend/services/dastGate.js`, called by the orchestrator right after the DAST stage) now follows the intended rule:

| Finding | Effect |
|---|---|
| SQL injection (CWE-89), reflected and stored XSS (CWE-79), command injection (CWE-78), path traversal (CWE-22), open redirect (CWE-601) at HIGH or CRITICAL | **blocks**: the run is STAGE_FAILED with the findings in `failure_reason`, Promote is never reached |
| passive header and cookie checks, CSRF heuristic, "DAST coverage incomplete", any other type | never blocks, whatever severity it carries |

ml-dast reports an open redirect as MEDIUM, so it blocks only when `DAST_GATE_SEVERITIES` includes MEDIUM. `DAST_GATE=off` disables the gate. The
gate applies to the ml-dast engine only, reads the stored scan of this execution and fails closed when that scan is missing or its finding count
does not match. The execution report shows DAST as Blocked and adds a "DAST security" gate.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| request `maxDepth` | 3 (0 to 8) | crawl depth |
| request `maxPages` | 50 | pages crawled |
| request `maxRequests` / backend `ML_DAST_MAX_REQUESTS` | 1000 (was 500) | all requests of the scan |
| request `maxRequestsPerEndpoint` / `ML_DAST_MAX_REQUESTS_PER_ENDPOINT` | 400 | per endpoint and phase |
| request `maxSeconds` / `ML_DAST_MAX_SECONDS` | 300 | wall clock |
| `ML_DAST_WELL_KNOWN` | on | read sitemap.xml, robots.txt, conventional OpenAPI paths |
| `ML_DAST_SAFE_CRAWL` | on | URL / form deny list |
| backend `DAST_GATE` | on | the DAST gate above |
| backend `DAST_GATE_SEVERITIES` | CRITICAL,HIGH | severities that block |

## Limits

- Endpoints that only JavaScript knows (a single-page app that builds its API calls in the browser) are found only through an OpenAPI document or seed paths. The TaskBoard test app shows it: 1 point found. A scan that finds no point now says so.
- Authenticated areas still need the v5 login profile.
- Seeds from files of the repository (rather than from the running app) are not read: ml-dast sees only the staging URL.

## Evidence (real v4 model, local copies of the apps, the same budget the backend used)

| App | Before (master, 500 requests) | After (this branch) |
|---|---|---|
| PHP test app | 5 findings; 5 of 8 points probed; stopped at 500 | 16 findings: reflected XSS x4, stored XSS x2, SQL injection, path traversal, command injection, open redirect, CSRF heuristic, 5 passive; 7 of 7 points probed; "Clear all messages" form refused; 778 requests, 67 s at 1000; 454 requests at 500 (4 points with the reduced list) |
| TaskBoard three-tier (clean) | 0 findings | 0 findings |
| two-tier Node app (clean) | 1 INFORMATIONAL, 0 points found | the same plus the "nothing was tested" notice |

Tests: `services-ml/ml-dast/tests/test_discovery_v6.py` (fixture apps `tests/vuln_apps.py`), plus updated v2/v3/v5 tests.
