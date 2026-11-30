/**
 * PostgreSQL repository for server-managed opaque sessions.
 *
 * @param {import('pg').Pool} pool
 */
export function createSessionRepository(pool) {
  if (!pool) throw new Error('PostgreSQL pool is required for session repository.');

  async function createSession({ id, userId, tokenHash, expiresAt, createdAt }) {
    const { rows } = await pool.query(
      `INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, user_id, expires_at, created_at`,
      [id, userId, tokenHash, expiresAt, createdAt]
    );
    return rows[0];
  }

  async function findSessionWithUserByTokenHash(tokenHash) {
    const { rows } = await pool.query(
      `SELECT
         s.id AS session_id,
         s.user_id AS user_id,
         s.expires_at AS expires_at,
         s.created_at AS session_created_at,
         u.id AS id,
         u.name AS name,
         u.email AS email,
         u.created_at AS user_created_at,
         u.updated_at AS user_updated_at
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1
       LIMIT 1`,
      [tokenHash]
    );
    return rows[0] || null;
  }

  async function deleteById(sessionId) {
    const res = await pool.query('DELETE FROM sessions WHERE id = $1', [sessionId]);
    return res.rowCount;
  }

  async function deleteByTokenHash(tokenHash) {
    const res = await pool.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    return res.rowCount;
  }

  async function deleteByUserId(userId) {
    const res = await pool.query('DELETE FROM sessions WHERE user_id = $1', [userId]);
    return res.rowCount;
  }

  async function purgeExpired(cutoffIso) {
    const res = await pool.query('DELETE FROM sessions WHERE expires_at <= $1', [cutoffIso]);
    return res.rowCount;
  }

  return {
    createSession,
    findSessionWithUserByTokenHash,
    deleteById,
    deleteByTokenHash,
    deleteByUserId,
    purgeExpired,
  };
}
