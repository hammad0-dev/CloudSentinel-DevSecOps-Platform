# Three-tier repositories: one image per component

A repository whose frontend and backend live in their own folders is built, scanned, deployed and promoted as two
components. A repository with a **Dockerfile at its root is always one image, exactly as before**; nothing here applies
to it.

## Repository layout

```
repo/
  frontend/   Dockerfile (nginx or nginx-unprivileged, static files), no package.json
  backend/    Dockerfile (Express or Python), package.json / requirements.txt, uses PostgreSQL
```

| Rule | Detail |
|---|---|
| Component | A sub-folder with its own application manifest (`package.json`, `requirements.txt`) **or** its own Dockerfile that serves static files (a `FROM` with nginx, httpd or caddy, or `.html` files) |
| Frontend | A static / nginx component, or a folder with a front-end framework (React, Vue, Vite, ...) |
| Backend | A folder with Express, Fastify, Flask, FastAPI, ... |
| Three-tier | frontend + backend + a PostgreSQL or MySQL client in the backend: RDS is created |
| Multi-component path | Used only when there is no Dockerfile at the root, there is no application manifest at the root, and both components are in sub-folders. Otherwise the repository is deployed as one image from the root, as before |
| Not a component | A sub-folder Dockerfile that does not serve static files (for example `tools/Dockerfile`) is ignored |

Ports come from each Dockerfile (`EXPOSE`). Both containers run as non-root on a port of 1024 or higher.
A folder without a Dockerfile (Node.js or Python only) gets a generated one.

### The frontend's proxy and the backend URL

The frontend gets three environment variables and nothing else from the platform:

| Variable | Value |
|---|---|
| `BACKEND_URL` | `http://p<id>-backend.cloudsentinel-p-<id>.svc.cluster.local:<backend port>` (the port is part of the URL) |
| `BACKEND_HOST` | `p<id>-backend.cloudsentinel-p-<id>.svc.cluster.local` |
| `BACKEND_PORT` | the backend's port (3000 in the fixture) |

The backend Service listens on the backend's own port, so the URL works as written. An nginx image that renders
`/etc/nginx/templates/*.template` at start (`proxy_pass ${BACKEND_URL}/;`) gets a writable `emptyDir` on
`/etc/nginx/conf.d`; the root filesystem stays read-only.

### Health path

For three-tier projects each component's readiness probe, and the Promote health check, use `/health` (or `/healthz`) when
the component's code or its nginx configuration mentions it, otherwise `/`. Single-image projects keep `/` (or
`PROMOTE_HEALTH_PATH`).

## Pipeline

| Stage | What happens |
|---|---|
| SAST | Scans the whole checkout: both folders (only `node_modules`, `.git`, build output and similar are skipped) |
| Dependency | `trivy fs` over the whole checkout, and the coverage check looks for manifests in every folder. As for any repository, `backend/` needs a lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) or the stage reports "manifests found but no package inventory" |
| IaC | `trivy config` over the whole checkout: both Dockerfiles and the generated per-component manifests (`k8s-generated/<component>/`); a missing Dockerfile is generated first |
| Deploy (Minikube) | One image per component, built with the component's own folder as the build context: `cloudsentinel-p<id>-frontend:<tag>`, `cloudsentinel-p<id>-backend:<tag>`. **Trivy scans every image**; any blocked or failed scan fails the run (all scans are recorded first). Backend: ClusterIP. Frontend: NodePort. Both rollouts are awaited and verified against their own image. The frontend URL is the staging URL |
| DAST | Scans the frontend URL; it reaches the API through its `/api/` proxy |
| Promote (EKS) | One scanned image per component is pushed to its own immutable ECR repository (tag = commit SHA), backend applied first, frontend gets the LoadBalancer, backend a ClusterIP; health check per component; any failure rolls every applied component back |

Promote still stops with `NEEDS_REVIEW` when a component has no scanned image, and on an unsupported layout.

### What the backend gets

| Where | Backend environment |
|---|---|
| EKS | `DB_HOST`, `DB_PORT`, `DB_NAME` from the ConfigMap (RDS outputs); `DB_USER`, `DB_PASSWORD` (and `DATABASE_URL`, if the code reads it) from the RDS-managed secret through an ExternalSecret. Other variable names the code reads become keys of the project's secret `cloudsentinel/p-<id>/backend` |
| Minikube (DAST) | **No database and no `DB_*` variables.** The test environment has no PostgreSQL. A `/health` that does not need the database passes; an API route that queries the database answers with an error during the scan |

### Recorded identities

The Deploy stage records one `deployment_history` row for the run. `app_name` is the frontend; `image_tag` lists both
images separated by a comma, frontend first. Auto deploy reads that list to find the local image of each component before
it promotes. Both images must still be present locally.

## Limits

- Exactly two components, named by role: `frontend` and `backend`. Anything else is a manual review.
- A repository's own Kubernetes manifests are not used in the multi-component path; the platform generates them (as it
  does for EKS).
- Older analyses (before this change) have no `backendPort` and keep the previous URL without a port.
- The Minikube DAST environment has no database (see above).

Tests: `backend/test/three-tier-pipeline.test.js`. Fixture: `test-fixtures/cloudsentinel-test-three-tier-docker/`.
