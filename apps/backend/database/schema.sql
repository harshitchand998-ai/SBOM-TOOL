-- =============================================================================
-- npm-sbom-tool PostgreSQL Schema Reference (Phase 2)
-- =============================================================================
-- Managed incrementally via numbered SQL files in backend/database/migrations/.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(255) NOT NULL UNIQUE,
  password_hash TEXT,
  google_id VARCHAR(255),
  profile_image TEXT,
  auth_provider VARCHAR(32) NOT NULL DEFAULT 'local',
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id ON users (google_id) WHERE google_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_users_auth_provider ON users (auth_provider);

CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  auth_method VARCHAR(32) NOT NULL DEFAULT 'password',
  reauth_expires_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions (token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS projects (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name VARCHAR(150) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_user_id ON projects (user_id);
CREATE INDEX IF NOT EXISTS idx_projects_user_updated ON projects (user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS scans (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  error_message TEXT,
  component_count INTEGER NOT NULL DEFAULT 0,
  vulnerability_count INTEGER NOT NULL DEFAULT 0,
  anomaly_count INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scans_project_created ON scans (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans (status);

CREATE TABLE IF NOT EXISTS scan_results (
  id UUID PRIMARY KEY,
  scan_id UUID NOT NULL UNIQUE REFERENCES scans (id) ON DELETE CASCADE,
  sbom_json JSONB,
  vulnerability_json JSONB,
  anomaly_json JSONB,
  report_json JSONB,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results (scan_id);

CREATE TABLE IF NOT EXISTS scan_comparisons (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  source_scan_id UUID NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  target_scan_id UUID NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  added_count INTEGER NOT NULL DEFAULT 0,
  removed_count INTEGER NOT NULL DEFAULT 0,
  changed_count INTEGER NOT NULL DEFAULT 0,
  unchanged_count INTEGER NOT NULL DEFAULT 0,
  comparison_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  CHECK (source_scan_id <> target_scan_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_comparisons_pair
  ON scan_comparisons (user_id, project_id, source_scan_id, target_scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_comparisons_project_created
  ON scan_comparisons (project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_comparisons_source_scan
  ON scan_comparisons (source_scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_comparisons_target_scan
  ON scan_comparisons (target_scan_id);
