-- 028: auto-deploy on by default (docs/auto-deploy.md). Idempotent. Requires 027.
-- BACK UP THE DATABASE FIRST (pg_dump): this changes the Promote settings of every existing project.
--
-- 1. Keep each project's Promote settings as they were before this migration (first run only; a re-run never
--    overwrites the saved values), so the change can be reverted:
--      UPDATE projects p SET promote_target=b.promote_target, promote_approval=b.promote_approval
--        FROM projects_promote_before_028 b WHERE b.project_id=p.id;
CREATE TABLE IF NOT EXISTS projects_promote_before_028 (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  promote_target TEXT NOT NULL,
  promote_approval TEXT NOT NULL,
  saved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO projects_promote_before_028 (project_id, promote_target, promote_approval)
  SELECT id, promote_target, promote_approval FROM projects
  WHERE NOT EXISTS (SELECT 1 FROM projects_promote_before_028)
ON CONFLICT (project_id) DO NOTHING;

-- 2. Every project promotes to EKS automatically after its gates pass; new projects get the same defaults.
UPDATE projects SET promote_target = 'eks', promote_approval = 'auto_after_gates'
  WHERE promote_target IS DISTINCT FROM 'eks' OR promote_approval IS DISTINCT FROM 'auto_after_gates';
ALTER TABLE projects ALTER COLUMN promote_target SET DEFAULT 'eks';
ALTER TABLE projects ALTER COLUMN promote_approval SET DEFAULT 'auto_after_gates';

-- 3. The owner confirms a project's architecture once; later passing runs with the same architecture deploy
--    without another confirmation. A different architecture needs a new confirmation.
CREATE TABLE IF NOT EXISTS auto_deploy_confirmations (
  project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  architecture TEXT NOT NULL CHECK (length(architecture) <= 40),
  architecture_key TEXT NOT NULL CHECK (length(architecture_key) <= 300),
  confirmed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. The live load-balancer URL of a deployment (set when Promote succeeds; shown on the Cloud page).
ALTER TABLE auto_deployments ADD COLUMN IF NOT EXISTS live_url TEXT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'auto_deployments_live_url_check') THEN
    ALTER TABLE auto_deployments ADD CONSTRAINT auto_deployments_live_url_check
      CHECK (live_url IS NULL OR (length(live_url) <= 300 AND live_url ~ '^https?://[a-z0-9.-]+(:[0-9]{1,5})?/?$'));
  END IF;
END $$;
