-- 003_scan_comparisons.sql
-- PostgreSQL schema for persisted SBOM dependency comparisons between completed project scans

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
