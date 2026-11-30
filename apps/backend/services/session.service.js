import crypto from 'node:crypto';
import { createSessionRepository } from '../repositories/session.repository.js';

/**
 * Creates a server-managed session service backed by PostgreSQL.
 * Raw session tokens exist only in browser HTTP-only cookies; PostgreSQL stores
 * only HMAC-SHA256 digests (`token_hash`).
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 * @param {string} deps.sessionSecret
 * @param {number} deps.sessionTtlMs
 */
export function createSessionService({ pool, sessionSecret, sessionTtlMs }) {
  if (!pool) throw new Error('PostgreSQL pool is required for session service.');
  if (typeof sessionSecret !== 'string' || sessionSecret.length < 16) {
    throw new Error('A valid sessionSecret is required for session service.');
  }

  const sessionRepo = createSessionRepository(pool);

  /**
   * Computes a non-reversible HMAC-SHA256 digest of a raw session token.
   */
  function hashToken(rawToken) {
    return crypto.createHmac('sha256', sessionSecret).update(rawToken).digest('hex');
  }

  /**
   * Creates a new persisted session for `userId` and returns `{ rawToken, session }`.
   */
  async function createSession(userId, customTtlMs = sessionTtlMs) {
    const id = crypto.randomUUID();
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashToken(rawToken);
    const now = Date.now();
    const createdAt = new Date(now).toISOString();
    const expiresAt = new Date(now + customTtlMs).toISOString();

    await sessionRepo.createSession({
      id,
      userId,
      tokenHash,
      expiresAt,
      createdAt,
    });

    return {
      rawToken,
      session: {
        id,
        userId,
        expiresAt,
        createdAt,
      },
    };
  }

  /**
   * Verifies a raw token from cookie, purges expired sessions if matched,
   * and returns safe `{ user, session }` or `null`.
   */
  async function verifySessionToken(rawToken) {
    if (typeof rawToken !== 'string' || rawToken.length < 32 || rawToken.length > 256) {
      return null;
    }

    const tokenHash = hashToken(rawToken);
    const row = await sessionRepo.findSessionWithUserByTokenHash(tokenHash);
    if (!row) {
      return null;
    }

    const expiresAtMs = row.expires_at instanceof Date
      ? row.expires_at.getTime()
      : Date.parse(row.expires_at);

    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
      await sessionRepo.deleteById(row.session_id);
      return null;
    }

    return {
      user: {
        id: row.id,
        name: row.name,
        email: row.email,
      },
      session: {
        id: row.session_id,
        userId: row.user_id,
        expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at,
        createdAt: row.session_created_at instanceof Date ? row.session_created_at.toISOString() : row.session_created_at,
      },
    };
  }

  /**
   * Revokes a single session using its raw cookie token.
   */
  async function deleteSessionByToken(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return 0;
    const tokenHash = hashToken(rawToken);
    return await sessionRepo.deleteByTokenHash(tokenHash);
  }

  /**
   * Revokes all sessions belonging to a user.
   */
  async function deleteUserSessions(userId) {
    return await sessionRepo.deleteByUserId(userId);
  }

  /**
   * Removes expired sessions from PostgreSQL.
   */
  async function purgeExpiredSessions(referenceDate = new Date()) {
    const cutoff = referenceDate instanceof Date ? referenceDate.toISOString() : String(referenceDate);
    return await sessionRepo.purgeExpired(cutoff);
  }

  return {
    hashToken,
    createSession,
    verifySessionToken,
    deleteSessionByToken,
    deleteUserSessions,
    purgeExpiredSessions,
  };
}
