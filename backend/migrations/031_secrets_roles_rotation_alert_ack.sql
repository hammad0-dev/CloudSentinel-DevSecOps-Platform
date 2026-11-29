-- 031: secrets roles, type policies, rotation history, expiry email notices (Module 9, SRS FR-20.3-20.6) and alert
-- acknowledgement (Module 11, SRS FR-19.5). Additive only; never stores a secret value.
-- Read-only project members (FR-20.5): see Secret metadata (masked), never change policies or rotate.
CREATE TABLE IF NOT EXISTS project_members (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role = 'member'),
  added_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (project_id, user_id)
);
CREATE INDEX IF NOT EXISTS project_members_user ON project_members (user_id);

-- Rotation policy per Secret type: a secret without its own policy inherits its type's (FR-20.4).
CREATE TABLE IF NOT EXISTS secret_type_policies (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  secret_type TEXT NOT NULL CHECK (length(secret_type) BETWEEN 1 AND 100 AND secret_type ~ '^[A-Za-z0-9./_-]+$'),
  rotation_days INTEGER NOT NULL CHECK (rotation_days BETWEEN 1 AND 3650),
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (project_id, secret_type)
);

-- Who rotated which secret and when (FR-20.3). Key COUNT only, never names' values; version_id is the AWS
-- Secrets Manager version id (not secret).
CREATE TABLE IF NOT EXISTS secret_rotations (
  id BIGSERIAL PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  namespace TEXT NOT NULL CHECK (namespace ~ '^cloudsentinel-p-[1-9][0-9]*$'),
  secret_name TEXT NOT NULL CHECK (length(secret_name) <= 253 AND secret_name ~ '^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'),
  target TEXT NOT NULL CHECK (target IN ('kubernetes', 'aws-secrets-manager')),
  keys_rotated INTEGER NOT NULL CHECK (keys_rotated BETWEEN 1 AND 50),
  restarted TEXT[] NOT NULL DEFAULT '{}',
  version_id TEXT CHECK (version_id IS NULL OR version_id ~ '^[A-Za-z0-9-]{1,64}$'),
  rotated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  rotated_by_email TEXT CHECK (rotated_by_email IS NULL OR length(rotated_by_email) <= 150),
  rotated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS secret_rotations_lookup ON secret_rotations (project_id, namespace, secret_name, rotated_at DESC);

-- One expiry email per secret and expiry date (FR-20.6).
CREATE TABLE IF NOT EXISTS secret_expiry_notices (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  namespace TEXT NOT NULL,
  secret_name TEXT NOT NULL,
  expires_at DATE NOT NULL,
  notified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (project_id, namespace, secret_name, expires_at)
);

-- Alert acknowledgement (FR-19.5).
ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS acknowledged_by TEXT CHECK (acknowledged_by IS NULL OR length(acknowledged_by) <= 150);
ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ;
