-- 030: existing/generated file sources and the NEEDS_FIX result of a pipeline run (docs/pipeline-files.md).
-- Idempotent. file_sources: {"dockerfile":"existing|generated","manifests":"existing|generated","terraform":"existing|generated|none"}.
-- needs_fix: {"problems":[{"kind","file","line","error","hint"}],"detectedAt"} when the run ended with status NEEDS_FIX.
ALTER TABLE pipeline_executions ADD COLUMN IF NOT EXISTS file_sources JSONB;
ALTER TABLE pipeline_executions ADD COLUMN IF NOT EXISTS needs_fix JSONB;
