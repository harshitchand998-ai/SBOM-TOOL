/**
 * PostgreSQL repository for server-managed opaque sessions.
 * Accepts either a pg.Pool or pg.PoolClient so session revocation participates in transactions.
 *
 * @param {import('pg').Pool | import('pg').PoolClient} db
 */
export function createSessionRepository(db) {
  if (!db) throw new Error('PostgreSQL pool or client is required for session repository.');

  async function createSession({
    id,
    userId,
    tokenHash,
    authMethod = 'password',
    reauthExpiresAt = null,
    expiresAt,
    createdAt,
  }) {
    const { rows } = await db.query(
      `INSERT INTO sessions (id, user_id, token_hash, auth_method, reauth_expires_at, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id, user_id, auth_method, reauth_expires_at, expires_at, created_at`,
      [id, userId, tokenHash, authMethod, reauthExpiresAt, expiresAt, createdAt]
    );
    return rows[0];
  }

  async function findSessionWithUserByTokenHash(tokenHash) {
    const { rows } = await db.query(
      `SELECT
         s.id AS session_id,
         s.user_id AS user_id,
         s.auth_method AS auth_method,
         s.reauth_expires_at AS reauth_expires_at,
         s.expires_at AS expires_at,
         s.created_at AS session_created_at,
         u.id AS id,
         u.name AS name,
         u.email AS email,
         (u.password_hash IS NOT NULL) AS has_password,
         u.google_id AS google_id,
         u.profile_image AS profile_image,
         u.auth_provider AS auth_provider,
         u.email_verified AS email_verified,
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
    const res = await db.query('DELETE FROM sessions WHERE id = $1', [sessionId]);
    return res.rowCount;
  }

  async function deleteByTokenHash(tokenHash) {
    const res = await db.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    return res.rowCount;
  }

  async function deleteByUserId(userId) {
    const res = await db.query('DELETE FROM sessions WHERE user_id = $1', [userId]);
    return res.rowCount;
  }

  async function deleteOtherSessionsByUserId(userId, keepSessionId) {
    const res = await db.query(
      'DELETE FROM sessions WHERE user_id = $1 AND id <> $2',
      [userId, keepSessionId]
    );
    return res.rowCount;
  }

  async function markSessionReauthenticated(sessionId, reauthExpiresAt) {
    const { rows } = await db.query(
      `UPDATE sessions
       SET auth_method = 'google',
           reauth_expires_at = $2
       WHERE id = $1
       RETURNING id, user_id, auth_method, reauth_expires_at, expires_at, created_at`,
      [sessionId, reauthExpiresAt]
    );
    return rows[0] || null;
  }

  async function clearSessionReauth(sessionId) {
    await db.query(
      'UPDATE sessions SET reauth_expires_at = NULL WHERE id = $1',
      [sessionId]
    );
  }

  async function purgeExpired(cutoffIso) {
    const res = await db.query('DELETE FROM sessions WHERE expires_at <= $1', [cutoffIso]);
    return res.rowCount;
  }

  return {
    createSession,
    findSessionWithUserByTokenHash,
    deleteById,
    deleteByTokenHash,
    deleteByUserId,
    deleteOtherSessionsByUserId,
    markSessionReauthenticated,
    clearSessionReauth,
    purgeExpired,
  };
}
