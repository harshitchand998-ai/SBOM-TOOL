import crypto from 'node:crypto';
import { createUserRepository } from '../repositories/user.repository.js';
import { DUMMY_PASSWORD_HASH, hashPassword, verifyPassword } from '../utils/password.js';
import { HttpError, validateLoginInput, validateRegisterInput } from '../utils/validation.js';

/**
 * Maps a database user row to an explicitly safe public projection without credentials.
 */
function toSafeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    email: row.email,
  };
}

/**
 * Creates the async PostgreSQL authentication service.
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 * @param {ReturnType<import('./session.service.js').createSessionService>} deps.sessionService
 */
export function createAuthService({ pool, sessionService }) {
  if (!pool) throw new Error('PostgreSQL pool is required for auth service.');
  if (!sessionService) throw new Error('sessionService is required for auth service.');

  const userRepo = createUserRepository(pool);

  /**
   * Registers a new user account, persists hashed credentials, and starts a session.
   */
  async function registerUser(payload) {
    const { name, email, password } = validateRegisterInput(payload);

    const existing = await userRepo.findByEmail(email);
    if (existing) {
      throw new HttpError(409, 'An account with this email already exists.', 'EMAIL_ALREADY_EXISTS');
    }

    const passwordHash = await hashPassword(password);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    try {
      await userRepo.createUser({
        id,
        name,
        email,
        passwordHash,
        createdAt: now,
        updatedAt: now,
      });
    } catch (err) {
      if (err?.code === '23505') {
        throw new HttpError(409, 'An account with this email already exists.', 'EMAIL_ALREADY_EXISTS');
      }
      throw err;
    }

    const user = { id, name, email };
    const { rawToken, session } = await sessionService.createSession(user.id);

    return { user, rawToken, session };
  }

  /**
   * Verifies credentials and creates a fresh server-managed session.
   */
  async function loginUser(payload) {
    const { email, password } = validateLoginInput(payload);

    const row = await userRepo.findByEmail(email);
    const targetHash = row ? row.password_hash : DUMMY_PASSWORD_HASH;
    const isPasswordValid = await verifyPassword(password, targetHash);

    if (!row || !isPasswordValid) {
      throw new HttpError(401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    const user = toSafeUser(row);
    const { rawToken, session } = await sessionService.createSession(user.id);

    return { user, rawToken, session };
  }

  /**
   * Fetches safe user profile metadata by ID.
   */
  async function getUserById(userId) {
    if (typeof userId !== 'string' || !userId) return null;
    return toSafeUser(await userRepo.findById(userId));
  }

  return {
    registerUser,
    loginUser,
    getUserById,
    toSafeUser,
  };
}
