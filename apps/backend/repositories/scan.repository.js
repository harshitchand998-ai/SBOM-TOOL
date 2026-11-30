import { withTransaction } from '../database/connection.js';

/**
 * PostgreSQL repository for scan jobs (`scans`) and JSONB results (`scan_results`).
 * Every query scopes strictly by `user_id` ownership.
 *
 * @param {import('pg').Pool} pool
 */
export function createScanRepository(pool) {
  if (!pool) throw new Error('PostgreSQL pool is required for scan repository.');

  async function createPendingScan({ id, projectId, userId, createdAt }) {
    const { rows } = await pool.query(
      `INSERT INTO scans (
         id, project_id, user_id, status,
         component_count, vulnerability_count, anomaly_count, created_at
       )
       VALUES ($1, $2, $3, 'pending', 0, 0, 0, $4)
       RETURNING id, project_id, user_id, status, error_message,
                 component_count, vulnerability_count, anomaly_count,
                 created_at, started_at, completed_at`,
      [id, projectId, userId, createdAt]
    );
    return rows[0];
  }

  async function hasActiveScanForProject(projectId, userId) {
    const { rows } = await pool.query(
      `SELECT id
       FROM scans
       WHERE project_id = $1 AND user_id = $2 AND status IN ('pending', 'running')
       LIMIT 1`,
      [projectId, userId]
    );
    return Boolean(rows[0]);
  }

  async function markRunning(scanId, startedAt) {
    const { rows } = await pool.query(
      `UPDATE scans
       SET status = 'running', started_at = $1
       WHERE id = $2
       RETURNING id, status, started_at`,
      [startedAt, scanId]
    );
    return rows[0] || null;
  }

  /**
   * Atomically updates scan status/counts and inserts/upserts the associated `scan_results` JSONB row.
   */
  async function saveCompletedScanResult({
    scanId,
    status,
    errorMessage = null,
    componentCount,
    vulnerabilityCount,
    anomalyCount,
    completedAt,
    resultId,
    sbomJson,
    vulnerabilityJson,
    anomalyJson,
    reportJson,
  }) {
    return await withTransaction(pool, async (client) => {
      const scanRes = await client.query(
        `UPDATE scans
         SET status = $1,
             error_message = $2,
             component_count = $3,
             vulnerability_count = $4,
             anomaly_count = $5,
             completed_at = $6
         WHERE id = $7
         RETURNING id, project_id, user_id, status, error_message,
                   component_count, vulnerability_count, anomaly_count,
                   created_at, started_at, completed_at`,
        [status, errorMessage, componentCount, vulnerabilityCount, anomalyCount, completedAt, scanId]
      );

      if (reportJson !== undefined || sbomJson !== undefined) {
        await client.query(
          `INSERT INTO scan_results (
             id, scan_id, sbom_json, vulnerability_json, anomaly_json, report_json, created_at
           )
           VALUES ($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6::jsonb, $7)
           ON CONFLICT (scan_id) DO UPDATE SET
             sbom_json = EXCLUDED.sbom_json,
             vulnerability_json = EXCLUDED.vulnerability_json,
             anomaly_json = EXCLUDED.anomaly_json,
             report_json = EXCLUDED.report_json`,
          [
            resultId,
            scanId,
            sbomJson === null || sbomJson === undefined ? null : JSON.stringify(sbomJson),
            vulnerabilityJson === null || vulnerabilityJson === undefined ? null : JSON.stringify(vulnerabilityJson),
            anomalyJson === null || anomalyJson === undefined ? null : JSON.stringify(anomalyJson),
            reportJson === null || reportJson === undefined ? null : JSON.stringify(reportJson),
            completedAt,
          ]
        );
      }

      return scanRes.rows[0] || null;
    });
  }

  async function markFailed(scanId, { errorMessage, completedAt }) {
    const { rows } = await pool.query(
      `UPDATE scans
       SET status = 'failed',
           error_message = $1,
           completed_at = $2
       WHERE id = $3
       RETURNING id, project_id, user_id, status, error_message,
                 component_count, vulnerability_count, anomaly_count,
                 created_at, started_at, completed_at`,
      [errorMessage, completedAt, scanId]
    );
    return rows[0] || null;
  }

  async function findByIdAndUser(scanId, userId) {
    const { rows } = await pool.query(
      `SELECT id, project_id, user_id, status, error_message,
              component_count, vulnerability_count, anomaly_count,
              created_at, started_at, completed_at
       FROM scans
       WHERE id = $1 AND user_id = $2
       LIMIT 1`,
      [scanId, userId]
    );
    return rows[0] || null;
  }

  async function findStatusByIdAndUser(scanId, userId) {
    const { rows } = await pool.query(
      `SELECT id, project_id, status, error_message,
              component_count, vulnerability_count, anomaly_count,
              created_at, started_at, completed_at
       FROM scans
       WHERE id = $1 AND user_id = $2
       LIMIT 1`,
      [scanId, userId]
    );
    return rows[0] || null;
  }

  async function findResultsByScanIdAndUser(scanId, userId) {
    const { rows } = await pool.query(
      `SELECT
         s.id,
         s.project_id,
         s.status,
         s.error_message,
         s.component_count,
         s.vulnerability_count,
         s.anomaly_count,
         s.created_at,
         s.started_at,
         s.completed_at,
         sr.sbom_json,
         sr.vulnerability_json,
         sr.anomaly_json,
         sr.report_json,
         sr.created_at AS results_created_at
       FROM scans s
       LEFT JOIN scan_results sr ON sr.scan_id = s.id
       WHERE s.id = $1 AND s.user_id = $2
       LIMIT 1`,
      [scanId, userId]
    );
    return rows[0] || null;
  }

  async function listByProjectAndUser(projectId, userId, { limit = 20, offset = 0 } = {}) {
    const [countRes, listRes] = await Promise.all([
      pool.query(
        'SELECT COUNT(*)::int AS total FROM scans WHERE project_id = $1 AND user_id = $2',
        [projectId, userId]
      ),
      pool.query(
        `SELECT id, project_id, status, error_message,
                component_count, vulnerability_count, anomaly_count,
                created_at, started_at, completed_at
         FROM scans
         WHERE project_id = $1 AND user_id = $2
         ORDER BY created_at DESC
         LIMIT $3 OFFSET $4`,
        [projectId, userId, limit, offset]
      ),
    ]);

    return {
      total: countRes.rows[0]?.total ?? 0,
      scans: listRes.rows,
      limit,
      offset,
    };
  }

  /**
   * Marks any scans left in `pending` or `running` state from an interrupted/crashed server process
   * as `failed` inside a PostgreSQL transaction without modifying `completed` or prior `failed` rows.
   *
   * @param {string} completedAt - ISO timestamp applied to recovered rows.
   * @param {string} errorMessage - Safe user-facing interruption notice.
   */
  async function recoverInterruptedScans(completedAt, errorMessage) {
    return await withTransaction(pool, async (client) => {
      const { rows } = await client.query(
        `UPDATE scans
         SET status = 'failed',
             error_message = COALESCE(NULLIF(error_message, ''), $1),
             completed_at = COALESCE(completed_at, $2)
         WHERE status IN ('pending', 'running')
         RETURNING id, project_id, user_id, status, error_message, completed_at`,
        [errorMessage, completedAt]
      );

      if (rows.length > 0) {
        const projectIds = [...new Set(rows.map((row) => row.project_id))];
        await client.query(
          `UPDATE projects
           SET updated_at = $1
           WHERE id = ANY($2::uuid[])`,
          [completedAt, projectIds]
        );
      }

      return rows;
    });
  }

  return {
    createPendingScan,
    hasActiveScanForProject,
    markRunning,
    saveCompletedScanResult,
    markFailed,
    recoverInterruptedScans,
    findByIdAndUser,
    findStatusByIdAndUser,
    findResultsByScanIdAndUser,
    listByProjectAndUser,
  };
}
