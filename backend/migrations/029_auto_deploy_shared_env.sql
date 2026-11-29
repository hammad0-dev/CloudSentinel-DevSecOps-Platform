-- 029: automatic shared environment and live health (docs/auto-deploy.md). Idempotent. Requires 027 and 028.
-- shared_env: what the deployment did with the shared EKS environment: creating | running (reused) | created.
-- health_*: last health check of the live URL (pending until the load balancer has an address).
ALTER TABLE auto_deployments ADD COLUMN IF NOT EXISTS shared_env TEXT;
ALTER TABLE auto_deployments ADD COLUMN IF NOT EXISTS health_status TEXT;
ALTER TABLE auto_deployments ADD COLUMN IF NOT EXISTS health_checked_at TIMESTAMPTZ;
ALTER TABLE auto_deployments ADD COLUMN IF NOT EXISTS health_detail TEXT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'auto_deployments_shared_env_check') THEN
    ALTER TABLE auto_deployments ADD CONSTRAINT auto_deployments_shared_env_check
      CHECK (shared_env IS NULL OR shared_env IN ('creating', 'running', 'created'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'auto_deployments_health_check') THEN
    ALTER TABLE auto_deployments ADD CONSTRAINT auto_deployments_health_check
      CHECK ((health_status IS NULL OR health_status IN ('pending', 'healthy', 'unhealthy')) AND (health_detail IS NULL OR length(health_detail) <= 200));
  END IF;
END $$;
