-- 032: account settings for a single account holder (Module 1). Additive and idempotent; no data is removed.
--   location, timezone     profile fields; timezone (IANA name) is used for the local time in deployment emails
--   auth_provider          how the account was created: 'password' (email and password) or 'google'
--   password_login         whether the account has a password the user chose (Google sign-ups get a random hash)
--   notify_pipeline_status the one optional email: pipeline run results. Deployment, confirmation, destroy and
--                          cost emails are always sent and have no setting.
ALTER TABLE users ADD COLUMN IF NOT EXISTS location VARCHAR(100);
ALTER TABLE users ADD COLUMN IF NOT EXISTS timezone VARCHAR(64);
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(20);
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_login BOOLEAN;
ALTER TABLE users ADD COLUMN IF NOT EXISTS notify_pipeline_status BOOLEAN NOT NULL DEFAULT TRUE;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_auth_provider_check' AND conrelid = 'users'::regclass) THEN
    ALTER TABLE users ADD CONSTRAINT users_auth_provider_check CHECK (auth_provider IS NULL OR auth_provider IN ('password', 'google'));
  END IF;
END $$;

-- Existing rows: Google sign-up is the only path that stores avatar_url, so those accounts are known Google accounts
-- without a chosen password. Every other existing account is left with auth_provider NULL (method not recorded) and
-- is assumed to have a password, which is what registration always required.
UPDATE users SET auth_provider = 'google', password_login = FALSE WHERE auth_provider IS NULL AND avatar_url IS NOT NULL;
UPDATE users SET password_login = TRUE WHERE password_login IS NULL;
