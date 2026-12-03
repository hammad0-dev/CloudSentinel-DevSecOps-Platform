-- 033: threat modeling and attack surface analysis (Module 3 FE-6). Additive and idempotent.
--   threat_models  one row per analysis: per pipeline execution (Threat model stage) or on demand (manual)
--   threats        one row per threat, STRIDE categories, severity factors, mitigation, mapped controls and the
--                  status after the run (CONFIRMED | MITIGATED | NOT_COVERED | PENDING)
-- Threats are also imported into governance (source THREAT_MODEL) but never count toward the pipeline gate.
CREATE TABLE IF NOT EXISTS threat_models (
  id SERIAL PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  pipeline_execution_id INTEGER REFERENCES pipeline_executions(id) ON DELETE SET NULL,
  trigger VARCHAR(20) NOT NULL DEFAULT 'pipeline',
  status VARCHAR(20) NOT NULL,
  architecture VARCHAR(20),
  method VARCHAR(60),
  model_json JSONB,
  attack_surface_json JSONB,
  summary_json JSONB,
  threat_count INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
  CONSTRAINT threat_models_status_check CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED', 'SKIPPED')),
  CONSTRAINT threat_models_trigger_check CHECK (trigger IN ('pipeline', 'manual')),
  CONSTRAINT threat_models_architecture_check CHECK (architecture IS NULL OR architecture IN ('one-tier', 'two-tier', 'three-tier', 'static', 'partial'))
);

CREATE TABLE IF NOT EXISTS threats (
  id SERIAL PRIMARY KEY,
  threat_model_id INTEGER NOT NULL REFERENCES threat_models(id) ON DELETE CASCADE,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  rule_id VARCHAR(20) NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  stride TEXT[] NOT NULL,
  element_type VARCHAR(20) NOT NULL,
  component_id VARCHAR(120) NOT NULL,
  component_name TEXT NOT NULL,
  impact TEXT NOT NULL,
  severity VARCHAR(10) NOT NULL,
  likelihood_score SMALLINT NOT NULL,
  impact_score SMALLINT NOT NULL,
  severity_explanation TEXT,
  mitigation TEXT NOT NULL,
  "references" TEXT[] NOT NULL DEFAULT '{}',
  controls TEXT[] NOT NULL DEFAULT '{}',
  status VARCHAR(20) NOT NULL,
  linked_findings JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
  fingerprint CHAR(64) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  CONSTRAINT threats_stride_check CHECK (cardinality(stride) >= 1 AND stride <@ ARRAY['S','T','R','I','D','E']::text[]),
  CONSTRAINT threats_severity_check CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  CONSTRAINT threats_status_check CHECK (status IN ('CONFIRMED', 'MITIGATED', 'NOT_COVERED', 'PENDING')),
  CONSTRAINT threats_scores_check CHECK (likelihood_score BETWEEN 1 AND 4 AND impact_score BETWEEN 1 AND 3),
  CONSTRAINT threats_fingerprint_check CHECK (fingerprint ~ '^[a-f0-9]{64}$')
);

CREATE INDEX IF NOT EXISTS threat_models_project_idx ON threat_models(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS threat_models_execution_idx ON threat_models(pipeline_execution_id);
CREATE INDEX IF NOT EXISTS threats_model_idx ON threats(threat_model_id);
CREATE INDEX IF NOT EXISTS threats_project_idx ON threats(project_id);
CREATE INDEX IF NOT EXISTS threats_severity_idx ON threats(severity);
CREATE INDEX IF NOT EXISTS threats_status_idx ON threats(status);
