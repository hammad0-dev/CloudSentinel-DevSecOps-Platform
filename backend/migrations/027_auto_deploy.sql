-- 027: auto-deploy (docs/auto-deploy.md). Additive and idempotent: new tables only, nothing existing is changed.
-- Emails sent by auto-deploy: one row per dedupe key; the recipient is stored only as a SHA-256 of the address.
CREATE TABLE IF NOT EXISTS auto_deploy_notifications (
  id SERIAL PRIMARY KEY,
  dedupe_key TEXT NOT NULL UNIQUE CHECK (length(dedupe_key) <= 300),
  recipient_key TEXT NOT NULL CHECK (recipient_key ~ '^[a-f0-9]{64}$'),
  kind TEXT NOT NULL CHECK (length(kind) <= 40),
  status TEXT NOT NULL CHECK (status IN ('RESERVED', 'SENT')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  sent_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS auto_deploy_notifications_rate ON auto_deploy_notifications (recipient_key, created_at);
