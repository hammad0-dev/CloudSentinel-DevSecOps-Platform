# cloudsentinel-test-three-tier-docker

Three-tier fixture for the per-component pipeline (docs/three-tier.md). Nothing at the repository root: the frontend
and the backend each live in their own folder with their own Dockerfile.

- `frontend/`: nginx-unprivileged, static files, no package.json, port 8080, `/health`, proxies `/api/` to `${BACKEND_URL}`.
- `backend/`: Express, port 3000, `/health`, PostgreSQL through `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`.

Expected classification: `three-tier`, components `frontend` (public) and `backend` (private), RDS `postgres`.
