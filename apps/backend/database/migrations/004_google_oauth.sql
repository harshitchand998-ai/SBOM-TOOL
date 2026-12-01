-- 004_google_oauth.sql
-- Adds Google OAuth identity linking, optional passwordless Google accounts,
-- and session authentication/re-authentication metadata while preserving existing users.

ALTER TABLE users
  ALTER COLUMN password_hash DROP NOT NULL,
  ADD COLUMN IF NOT EXISTS google_id VARCHAR(255),
  ADD COLUMN IF NOT EXISTS profile_image TEXT,
  ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(32) NOT NULL DEFAULT 'local',
  ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id
  ON users (google_id)
  WHERE google_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_auth_provider
  ON users (auth_provider);

ALTER TABLE sessions
  ADD COLUMN IF NOT EXISTS auth_method VARCHAR(32) NOT NULL DEFAULT 'password',
  ADD COLUMN IF NOT EXISTS reauth_expires_at TIMESTAMPTZ;
