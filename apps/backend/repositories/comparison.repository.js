/**
 * PostgreSQL repository for persisted SBOM dependency comparisons (`scan_comparisons`).
 * Every query scopes strictly by `user_id` ownership.
 *
 * @param {import('pg').Pool} pool
 */
export function createComparisonRepository(pool) {
  if (!pool) throw new Error('PostgreSQL pool is required for comparison repository.');

  async function upsertComparison({
    id,
    userId,
    projectId,
    sourceScanId,
    targetScanId,
    summary,
    comparisonJson,
    createdAt,
  }) {
    const { rows } = await pool.query(
      `INSERT INTO scan_comparisons (
         id, user_id, project_id, source_scan_id, target_scan_id,
         added_count, removed_count, changed_count, unchanged_count,
         comparison_json, created_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11)
       ON CONFLICT (user_id, project_id, source_scan_id, target_scan_id) DO UPDATE SET
         added_count = EXCLUDED.added_count,
         removed_count = EXCLUDED.removed_count,
         changed_count = EXCLUDED.changed_count,
         unchanged_count = EXCLUDED.unchanged_count,
         comparison_json = EXCLUDED.comparison_json,
         created_at = EXCLUDED.created_at
       RETURNING id, user_id, project_id, source_scan_id, target_scan_id,
                 added_count, removed_count, changed_count, unchanged_count,
                 comparison_json, created_at`,
      [
        id,
        userId,
        projectId,
        sourceScanId,
        targetScanId,
        Number(summary?.added ?? 0),
        Number(summary?.removed ?? 0),
        Number(summary?.changed ?? 0),
        Number(summary?.unchanged ?? 0),
        JSON.stringify(comparisonJson),
        createdAt,
      ]
    );
    return rows[0];
  }

  async function findByIdAndUser(comparisonId, userId) {
    const { rows } = await pool.query(
      `SELECT id, user_id, project_id, source_scan_id, target_scan_id,
              added_count, removed_count, changed_count, unchanged_count,
              comparison_json, created_at
       FROM scan_comparisons
       WHERE id = $1 AND user_id = $2
       LIMIT 1`,
      [comparisonId, userId]
    );
    return rows[0] || null;
  }

  async function listByProjectAndUser(projectId, userId, { limit = 20, offset = 0 } = {}) {
    const { rows } = await pool.query(
      `SELECT id, project_id, source_scan_id, target_scan_id,
              added_count, removed_count, changed_count, unchanged_count,
              created_at
       FROM scan_comparisons
       WHERE project_id = $1 AND user_id = $2
       ORDER BY created_at DESC
       LIMIT $3 OFFSET $4`,
      [projectId, userId, limit, offset]
    );
    return rows;
  }

  return {
    upsertComparison,
    findByIdAndUser,
    listByProjectAndUser,
  };
}
