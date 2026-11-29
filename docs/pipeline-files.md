# Pipeline view, the repository's own files and NEEDS FIX

## Visible flow

**SAST → Dependency → IaC → DAST → Promote**

DAST needs a running copy of the app, so the pipeline still deploys it to Minikube first. That test deploy is not
shown as a stage of its own. It appears inside the DAST card as **Test environment: ready / failed / needs fix**,
with the staging URL when it is ready. This applies to the CI/CD page, the execution report (page, JSON, HTML),
the pipeline status emails and the Promote/auto-deploy reasons.

| Where | What you see |
|---|---|
| CI/CD page | five cards: the DAST card carries the test environment line and the staging URL |
| Execution report | stage table without a Deploy row; the DAST row has `testEnvironment` (`status`, `stagingUrl`, derived duration) |
| Pipeline status email | `- DAST: PASSED (test environment: ready)` |
| Gate rules | no Deploy rule; the DAST rule (engine `ml-dast`) says the test environment must be ready first |

Internally nothing changed: `stages_completed` still records `Deploy`, and Promote, deployment eligibility and
auto deploy still require it. Every gate and safety control is unchanged.

Engine labels name the ML engines with their versions (`ml-sast`, `ml-dast`, from the scan's model record). A legacy
benchmark scan is labelled "Legacy SAST/DAST engine (benchmark only)". The frozen legacy code was not changed.

## The repository's own files

| File | Detected at | Used when present | Generated when missing |
|---|---|---|---|
| Dockerfile | repository root | yes | Python or Node.js template (`generateDockerfileContent`) |
| Kubernetes manifests | `k8s/`, `kubernetes/`, `deploy/` or the root: `*deployment*` / `*service*` `.yaml`/`.yml` | yes | Deployment + NodePort Service (`generateK8sManifests`) |
| Terraform | any `*.tf` up to 4 levels deep (not `.terraform`, `node_modules`, `.git`, `k8s-generated`) | validated (see below) | only at Promote for EKS projects (the engine template); otherwise `none` |

Each run records `pipeline_executions.file_sources`, for example
`{"dockerfile":"existing","manifests":"generated","terraform":"none"}` (migration 030). The CI/CD page and the
execution report show it per file ("existing (your file)" or "generated").

**Scans cover the files that are used.**
- The IaC stage adds the generated Dockerfile and manifests (`k8s-generated/`) to its checkout, but only for the
  files the repository does not have. Trivy therefore scans the files that will run. Provenance-bound runs are not
  changed.
- The image scan always scans the image built from the Dockerfile that was used.
- On local checks, the generated Python and Node.js files have only LOW Trivy findings, so the IaC gate (CRITICAL)
  gives the same result as before.

## NEEDS FIX

Before DAST and Promote, the deploy step validates the user's **own** files:

| File | Check | Problem recorded |
|---|---|---|
| Dockerfile | `docker build` | the `Dockerfile:N` line, the BuildKit error, a hint (unknown instruction, missing COPY source, base image, failed RUN, syntax) |
| Kubernetes manifests | `kubectl create --dry-run=client`, then `kubectl apply --dry-run=server` with Kyverno admission | the file and line from kubectl (YAML line, unknown field); for a Kyverno denial, the policy/rule message at the line that names the resource, plus a hint (runAsNonRoot, limits, privileged, ...) |
| Terraform | `terraform init -backend=false` + `terraform validate -json`, per directory | every error diagnostic with file and line, plus a hint |

On any such error:
- the run ends with status **`NEEDS_FIX`**, not FAILED or ERROR;
- the run stops before DAST and Promote, and nothing is deployed;
- the deploy step is not retried;
- `pipeline_executions.needs_fix` stores `{problems: [{kind, file, line, error, hint}], detectedAt}`;
- `failure_reason` reads, for example, `Needs fix: 2 problems in your files (Dockerfile line 1, infra/main.tf line 6). Fix the file and push again.`

The owner is emailed:
- The email has the same list, a "How to fix" line per problem, and the instruction to fix the file and push again.
- With auto deploy on, this is the pipeline status email, with subject `...: NEEDS FIX`.
- With `AUTO_DEPLOY_ENABLED=false` it is sent anyway, through `notifyNeedsFix`.
- It is sent once per run.

The CI/CD page shows the same details in a NEEDS FIX panel, and the DAST card says "Needs fix". The report page and
the HTML export show them too.

The next push starts a new run as usual. All stages run again, because the commit changed. When the files are
valid, the run continues to DAST and Promote.

These are **not** NEEDS FIX:
- **Generated files.** Their errors stay ordinary stage failures.
- **Infrastructure errors**, for example the Docker daemon, the network, the cluster not reachable, or Terraform
  providers that cannot be downloaded (the Terraform check is then skipped and logged). A parse-level error in the
  same output still counts as the user's: kubectl can print a YAML error and a connection error together.

Supported targets are Python and Node.js repositories (CLAUDE.md scope).

## Setup

```bash
cd backend && npm run migrate:pipeline-files   # migration 030, idempotent
```

Without migration 030 the pipeline still runs. The NEEDS_FIX status and `failure_reason` are still written, but
`file_sources` and `needs_fix` are not stored, and a warning is logged.

## Tests

| Test | Covers |
|---|---|
| `backend/test/file-validation.test.js` | detection on the fixtures, the parsers on captured real output, the hints, infra vs user errors, `terraform validate`, and real docker / kubectl / terraform runs on the broken fixtures (skipped when the tool is missing), IaC files used |
| `backend/test/deployment-rollout.test.js` | the deploy step with a broken Dockerfile, a broken manifest, a Kyverno denial of the user's manifests, broken Terraform plus a broken Dockerfile together, a generated Dockerfile failure (not NEEDS FIX), an infra error (not NEEDS FIX), and file sources recorded |
| `backend/test/orchestrator-authorization.test.js` | NEEDS_FIX status, no retry, no DAST, details stored, owner notified with auto deploy off |
| `backend/test/needs-fix-email.test.js` | the NEEDS FIX email (file, line, error, hint, push again), sent once with auto deploy off, stage rows without Deploy |
| `backend/test/execution-report.test.js` | report stages without Deploy, the test environment in DAST, gate rules without Deploy/Sonar/ZAP |
| `frontend/src/utils/pipelineStages.test.js`, `frontend/src/utils/executionReport.test.js`, `frontend/tests/pipeline-render.test.cjs` | the visible flow, the DAST test environment line, the NEEDS FIX panel, files used, the HTML export |

Fixtures are in `backend/test/fixtures/needs-fix/`: `broken-dockerfile` (`FORM` typo), `broken-manifest` (bad
indentation on line 18), `broken-terraform` (`valeu` instead of `value`) and `clean`.
