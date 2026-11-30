/**
 * PostgreSQL repository for user-owned projects.
 * All read/update/delete operations enforce `user_id` ownership at the query level.
 *
 * @param {import('pg').Pool} pool
 */
export function createProjectRepository(pool) {
  if (!pool) throw new Error('PostgreSQL pool is required for project repository.');

  async function createProject({ id, userId, name, description, createdAt, updatedAt }) {
    const { rows } = await pool.query(
      `INSERT INTO projects (id, user_id, name, description, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, user_id, name, description, created_at, updated_at`,
      [id, userId, name, description, createdAt, updatedAt]
    );
    return rows[0];
  }

  async function listByUser(userId) {
    const { rows } = await pool.query(
      `SELECT
         p.id,
         p.name,
         p.description,
         p.created_at,
         p.updated_at,
         COALESCE(stats.scan_count, 0)::int AS scan_count,
         latest.id AS latest_scan_id,
         latest.status AS latest_scan_status,
         latest.created_at AS latest_scan_at
       FROM projects p
       LEFT JOIN LATERAL (
         SELECT COUNT(*)::int AS scan_count
         FROM scans s
         WHERE s.project_id = p.id AND s.user_id = p.user_id
       ) stats ON TRUE
       LEFT JOIN LATERAL (
         SELECT s.id, s.status, s.created_at
         FROM scans s
         WHERE s.project_id = p.id AND s.user_id = p.user_id
         ORDER BY s.created_at DESC
         LIMIT 1
       ) latest ON TRUE
       WHERE p.user_id = $1
       ORDER BY p.updated_at DESC, p.created_at DESC`,
      [userId]
    );
    return rows;
  }

  async function findByIdAndUser(projectId, userId) {
    const { rows } = await pool.query(
      `SELECT
         p.id,
         p.user_id,
         p.name,
         p.description,
         p.created_at,
         p.updated_at,
         COALESCE(stats.scan_count, 0)::int AS scan_count,
         latest.id AS latest_scan_id,
         latest.status AS latest_scan_status,
         latest.component_count AS latest_component_count,
         latest.vulnerability_count AS latest_vulnerability_count,
         latest.anomaly_count AS latest_anomaly_count,
         latest.created_at AS latest_scan_at,
         latest.completed_at AS latest_completed_at
       FROM projects p
       LEFT JOIN LATERAL (
         SELECT COUNT(*)::int AS scan_count
         FROM scans s
         WHERE s.project_id = p.id AND s.user_id = p.user_id
       ) stats ON TRUE
       LEFT JOIN LATERAL (
         SELECT
           s.id,
           s.status,
           s.component_count,
           s.vulnerability_count,
           s.anomaly_count,
           s.created_at,
           s.completed_at
         FROM scans s
         WHERE s.project_id = p.id AND s.user_id = p.user_id
         ORDER BY s.created_at DESC
         LIMIT 1
       ) latest ON TRUE
       WHERE p.id = $1 AND p.user_id = $2
       LIMIT 1`,
      [projectId, userId]
    );
    return rows[0] || null;
  }

  async function updateByIdAndUser(projectId, userId, fields) {
    const setClauses = [];
    const params = [];
    let idx = 1;

    if (fields.name !== undefined) {
      setClauses.push(`name = $${idx++}`);
      params.push(fields.name);
    }
    if (fields.description !== undefined) {
      setClauses.push(`description = $${idx++}`);
      params.push(fields.description);
    }
    setClauses.push(`updated_at = $${idx++}`);
    params.push(fields.updatedAt || new Date().toISOString());

    params.push(projectId, userId);

    const { rows } = await pool.query(
      `UPDATE projects
       SET ${setClauses.join(', ')}
       WHERE id = $${idx++} AND user_id = $${idx}
       RETURNING id, user_id, name, description, created_at, updated_at`,
      params
    );
    return rows[0] || null;
  }

  async function touchUpdatedAt(projectId, userId, updatedAt) {
    await pool.query(
      'UPDATE projects SET updated_at = $1 WHERE id = $2 AND user_id = $3',
      [updatedAt, projectId, userId]
    );
  }

  async function deleteByIdAndUser(projectId, userId) {
    const res = await pool.query(
      'DELETE FROM projects WHERE id = $1 AND user_id = $2',
      [projectId, userId]
    );
    return res.rowCount > 0;
  }

  return {
    createProject,
    listByUser,
    findByIdAndUser,
    updateByIdAndUser,
    touchUpdatedAt,
    deleteByIdAndUser,
  };
}
