import crypto from 'node:crypto';
import { withTransaction } from '../database/connection.js';
import { createSessionRepository } from '../repositories/session.repository.js';
import { createUserRepository } from '../repositories/user.repository.js';
import { createOAuthChallenge } from '../utils/googleOAuth.js';
import { DUMMY_PASSWORD_HASH, hashPassword, verifyPassword } from '../utils/password.js';
import {
  HttpError,
  validateChangePasswordInput,
  validateGoogleLinkInput,
  validateLoginInput,
  validateRegisterInput,
  validateSetPasswordInput,
} from '../utils/validation.js';

const REAUTH_WINDOW_MS = 10 * 60 * 1000;

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Maps a database user row to an explicitly safe public projection without credentials.
 */
function toSafeUser(row, options = {}) {
  if (!row) return null;
  const hasPassword = row.has_password !== undefined
    ? Boolean(row.has_password)
    : Boolean(row.password_hash);
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    authProvider: row.auth_provider || 'local',
    hasPassword,
    hasGoogleLinked: Boolean(row.google_id),
    profileImage: row.profile_image || null,
    emailVerified: Boolean(row.email_verified),
    ...(options.reauthVerified !== undefined ? { reauthVerified: Boolean(options.reauthVerified) } : {}),
  };
}

/**
 * Creates the async PostgreSQL authentication service supporting email/password,
 * Google OAuth 2.0 / OIDC login & account linking, and authenticated password management.
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 * @param {ReturnType<import('./session.service.js').createSessionService>} deps.sessionService
 * @param {ReturnType<import('../utils/googleOAuth.js').createGoogleOAuthClient>} [deps.googleOAuthClient]
 */
export function createAuthService({ pool, sessionService, googleOAuthClient = null }) {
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

    let createdRow;
    try {
      createdRow = await userRepo.createUser({
        id,
        name,
        email,
        passwordHash,
        authProvider: 'local',
        emailVerified: false,
        createdAt: now,
        updatedAt: now,
      });
    } catch (err) {
      if (err?.code === '23505') {
        throw new HttpError(409, 'An account with this email already exists.', 'EMAIL_ALREADY_EXISTS');
      }
      throw err;
    }

    const user = toSafeUser(createdRow, { reauthVerified: false });
    const { rawToken, session } = await sessionService.createSession(user.id, {
      authMethod: 'password',
    });

    return { user, rawToken, session };
  }

  /**
   * Verifies credentials and creates a fresh server-managed session.
   */
  async function loginUser(payload) {
    const { email, password } = validateLoginInput(payload);

    const row = await userRepo.findByEmail(email);
    const targetHash = row?.password_hash || DUMMY_PASSWORD_HASH;
    const isPasswordValid = await verifyPassword(password, targetHash);

    if (!row || !row.password_hash || !isPasswordValid) {
      throw new HttpError(401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    const user = toSafeUser(row, { reauthVerified: false });
    const { rawToken, session } = await sessionService.createSession(user.id, {
      authMethod: 'password',
    });

    return { user, rawToken, session };
  }

  /**
   * Initiates Google OAuth 2.0 Authorization Code + OIDC authentication/reauth flow.
   */
  function startGoogleAuth({ mode = 'signin', intent = 'login', currentUser = null } = {}) {
    if (!googleOAuthClient || !googleOAuthClient.isEnabled()) {
      throw new HttpError(
        503,
        'Google Sign-In is not configured on this server yet.',
        'GOOGLE_OAUTH_NOT_CONFIGURED'
      );
    }

    const safeIntent = intent === 'reauth' ? 'reauth' : 'login';
    if (safeIntent === 'reauth' && !currentUser) {
      throw new HttpError(401, 'Sign in before verifying your Google identity.', 'UNAUTHORIZED');
    }

    const challenge = createOAuthChallenge();
    const authUrl = googleOAuthClient.buildAuthorizationUrl({
      state: challenge.state,
      nonce: challenge.nonce,
      codeChallenge: challenge.codeChallenge,
      loginHint: safeIntent === 'reauth' ? currentUser.email : undefined,
    });

    return {
      authUrl,
      statePayload: {
        state: challenge.state,
        nonce: challenge.nonce,
        codeVerifier: challenge.codeVerifier,
        mode: mode === 'signup' ? 'signup' : 'signin',
        intent: safeIntent,
        reauthUserId: safeIntent === 'reauth' ? currentUser.id : null,
      },
    };
  }

  /**
   * Completes Google OAuth callback: verifies state cookie, exchanges code, verifies ID token,
   * and performs strict account lookup/creation/linking or re-authentication.
   */
  async function completeGoogleCallback({
    code,
    state,
    oauthError,
    statePayload,
    currentUser = null,
    currentSession = null,
  }) {
    if (!googleOAuthClient || !googleOAuthClient.isEnabled()) {
      throw new HttpError(
        503,
        'Google Sign-In is not configured on this server yet.',
        'GOOGLE_OAUTH_NOT_CONFIGURED'
      );
    }

    if (oauthError) {
      const normalizedErr = String(oauthError).trim().toLowerCase();
      if (normalizedErr === 'access_denied') {
        throw new HttpError(401, 'Google sign-in was cancelled or access was denied.', 'GOOGLE_OAUTH_CANCELLED');
      }
      throw new HttpError(401, 'Google authentication did not succeed.', 'GOOGLE_OAUTH_FAILED');
    }

    if (
      !statePayload ||
      typeof state !== 'string' ||
      !state ||
      !timingSafeEqualStr(state, statePayload.state)
    ) {
      throw new HttpError(400, 'Invalid or expired Google OAuth state parameter.', 'INVALID_OAUTH_STATE');
    }

    if (typeof code !== 'string' || !code.trim()) {
      throw new HttpError(400, 'Missing Google authorization code in callback.', 'MISSING_OAUTH_CODE');
    }

    const tokenResponse = await googleOAuthClient.exchangeAuthorizationCode({
      code: code.trim(),
      codeVerifier: statePayload.codeVerifier,
    });

    const profile = await googleOAuthClient.verifyIdToken(tokenResponse.id_token, {
      expectedNonce: statePayload.nonce,
    });

    const now = new Date().toISOString();
    const reauthExpiresAt = new Date(Date.now() + REAUTH_WINDOW_MS).toISOString();

    // Handle explicit re-authentication for Google-only Set Password protection
    if (statePayload.intent === 'reauth') {
      if (!currentUser || !currentSession || currentUser.id !== statePayload.reauthUserId) {
        throw new HttpError(401, 'Authenticated session required to complete Google verification.', 'UNAUTHORIZED');
      }
      const accountRow = await userRepo.findByIdWithCredentials(currentUser.id);
      if (!accountRow || !accountRow.google_id || accountRow.google_id !== profile.googleId) {
        throw new HttpError(
          403,
          'Signed-in Google account does not match your account identity.',
          'GOOGLE_IDENTITY_MISMATCH'
        );
      }

      await sessionService.markSessionReauthenticated(currentSession.id, REAUTH_WINDOW_MS);
      return {
        status: 'reauthenticated',
        user: toSafeUser(accountRow, { reauthVerified: true }),
      };
    }

    // 1. Existing user matching verified Google identity (`google_id`)
    const existingByGoogle = await userRepo.findByGoogleId(profile.googleId);
    if (existingByGoogle) {
      const syncedRow = await userRepo.syncGoogleMetadata({
        userId: existingByGoogle.id,
        profileImage: profile.profileImage,
        updatedAt: now,
      });
      const user = toSafeUser(syncedRow || existingByGoogle, { reauthVerified: true });
      const { rawToken, session } = await sessionService.createSession(user.id, {
        authMethod: 'google',
        reauthExpiresAt,
      });
      return {
        status: 'authenticated',
        created: false,
        user,
        rawToken,
        session,
      };
    }

    // 2. Check for existing account matching verified Google email
    const existingByEmail = await userRepo.findByEmail(profile.email);
    if (existingByEmail) {
      if (existingByEmail.google_id && existingByEmail.google_id !== profile.googleId) {
        throw new HttpError(
          409,
          'This email address is already linked to a different Google account.',
          'GOOGLE_IDENTITY_CONFLICT'
        );
      }

      if (!existingByEmail.password_hash) {
        throw new HttpError(
          409,
          'Existing account cannot be auto-linked safely without verification.',
          'ACCOUNT_LINK_CONFLICT'
        );
      }

      // Require password verification before linking an existing local email/password account
      return {
        status: 'link_required',
        email: existingByEmail.email,
        linkPayload: {
          userId: existingByEmail.id,
          email: existingByEmail.email,
          googleId: profile.googleId,
          profileImage: profile.profileImage,
        },
      };
    }

    // 3. Create new Google-authenticated user atomically
    const newId = crypto.randomUUID();
    let createdRow;
    try {
      createdRow = await userRepo.createUser({
        id: newId,
        name: profile.name,
        email: profile.email,
        passwordHash: null,
        googleId: profile.googleId,
        profileImage: profile.profileImage,
        authProvider: 'google',
        emailVerified: true,
        createdAt: now,
        updatedAt: now,
      });
    } catch (err) {
      if (err?.code === '23505') {
        throw new HttpError(
          409,
          'An account with this email or Google identity already exists.',
          'DUPLICATE_GOOGLE_IDENTITY'
        );
      }
      throw err;
    }

    const user = toSafeUser(createdRow, { reauthVerified: true });
    const { rawToken, session } = await sessionService.createSession(user.id, {
      authMethod: 'google',
      reauthExpiresAt,
    });

    return {
      status: 'authenticated',
      created: true,
      user,
      rawToken,
      session,
    };
  }

  /**
   * Links a verified Google OAuth identity to an existing email/password account ONLY after
   * verifying the existing account's password via scrypt.
   */
  async function linkGoogleAccount({ linkPayload, password }) {
    validateGoogleLinkInput({ password });

    if (
      !linkPayload ||
      typeof linkPayload.userId !== 'string' ||
      typeof linkPayload.googleId !== 'string' ||
      typeof linkPayload.email !== 'string'
    ) {
      throw new HttpError(
        400,
        'Your Google linking request has expired. Please continue with Google again.',
        'GOOGLE_LINK_EXPIRED'
      );
    }

    const now = new Date().toISOString();
    const reauthExpiresAt = new Date(Date.now() + REAUTH_WINDOW_MS).toISOString();

    const linkedRow = await withTransaction(pool, async (client) => {
      const txUserRepo = createUserRepository(client);
      const accountRow = await txUserRepo.findByIdWithCredentials(linkPayload.userId);
      if (!accountRow || accountRow.email.toLowerCase() !== linkPayload.email.toLowerCase()) {
        throw new HttpError(404, 'Target user account no longer exists.', 'ACCOUNT_NOT_FOUND');
      }

      if (!accountRow.password_hash) {
        throw new HttpError(409, 'This account does not have a local password to verify.', 'ACCOUNT_LINK_CONFLICT');
      }

      if (accountRow.google_id && accountRow.google_id !== linkPayload.googleId) {
        throw new HttpError(
          409,
          'This account is already linked to a different Google account.',
          'GOOGLE_IDENTITY_CONFLICT'
        );
      }

      const conflictingGoogleOwner = await txUserRepo.findByGoogleId(linkPayload.googleId);
      if (conflictingGoogleOwner && conflictingGoogleOwner.id !== accountRow.id) {
        throw new HttpError(
          409,
          'This Google account is already registered to another user.',
          'DUPLICATE_GOOGLE_IDENTITY'
        );
      }

      const isPasswordValid = await verifyPassword(password, accountRow.password_hash);
      if (!isPasswordValid) {
        throw new HttpError(401, 'Incorrect password. Account linking was rejected.', 'INVALID_CREDENTIALS');
      }

      try {
        return await txUserRepo.linkGoogleIdentity({
          userId: accountRow.id,
          googleId: linkPayload.googleId,
          profileImage: linkPayload.profileImage || null,
          authProvider: 'local+google',
          updatedAt: now,
        });
      } catch (err) {
        if (err?.code === '23505') {
          throw new HttpError(
            409,
            'This Google account is already registered to another user.',
            'DUPLICATE_GOOGLE_IDENTITY'
          );
        }
        throw err;
      }
    });

    const user = toSafeUser(linkedRow, { reauthVerified: true });
    const { rawToken, session } = await sessionService.createSession(user.id, {
      authMethod: 'google',
      reauthExpiresAt,
    });

    return { user, rawToken, session };
  }

  /**
   * Changes the password for an authenticated user who already has a local password hash,
   * then revokes all other active sessions belonging to that user.
   */
  async function changePassword({ userId, currentSessionId, payload }) {
    const { currentPassword, newPassword } = validateChangePasswordInput(payload);
    const now = new Date().toISOString();

    const accountRow = await userRepo.findByIdWithCredentials(userId);
    if (!accountRow) {
      throw new HttpError(404, 'User account not found.', 'ACCOUNT_NOT_FOUND');
    }

    if (!accountRow.password_hash) {
      throw new HttpError(
        400,
        'This Google account does not have a local password yet. Use Set Password instead.',
        'PASSWORD_NOT_SET'
      );
    }

    const currentValid = await verifyPassword(currentPassword, accountRow.password_hash);
    if (!currentValid) {
      throw new HttpError(401, 'Current password is incorrect.', 'INVALID_CURRENT_PASSWORD');
    }

    const nextHash = await hashPassword(newPassword);
    const nextProvider = accountRow.google_id ? 'local+google' : 'local';

    const result = await withTransaction(pool, async (client) => {
      const txUserRepo = createUserRepository(client);
      const txSessionRepo = createSessionRepository(client);

      const updatedUser = await txUserRepo.updatePasswordHash({
        userId,
        passwordHash: nextHash,
        authProvider: nextProvider,
        updatedAt: now,
      });

      const revokedCount = currentSessionId
        ? await txSessionRepo.deleteOtherSessionsByUserId(userId, currentSessionId)
        : 0;

      return { updatedUser, revokedCount };
    });

    return {
      user: toSafeUser(result.updatedUser),
      revokedOtherSessions: result.revokedCount,
    };
  }

  /**
   * Sets an initial local password for a Google-only account after verifying that the session
   * carries a fresh Google authentication/re-authentication proof. Preserves Google Sign-In.
   */
  async function setPasswordForGoogleUser({ userId, currentSession, payload }) {
    const { newPassword } = validateSetPasswordInput(payload);
    const now = new Date().toISOString();

    const accountRow = await userRepo.findByIdWithCredentials(userId);
    if (!accountRow) {
      throw new HttpError(404, 'User account not found.', 'ACCOUNT_NOT_FOUND');
    }

    if (accountRow.password_hash) {
      throw new HttpError(
        409,
        'A password is already configured for this account. Use Change Password instead.',
        'PASSWORD_ALREADY_SET'
      );
    }

    if (!currentSession || !currentSession.reauthVerified) {
      throw new HttpError(
        403,
        'Please verify your identity with Google before setting a password.',
        'REAUTH_REQUIRED',
        { reauthUrl: '/api/auth/google?intent=reauth' }
      );
    }

    const nextHash = await hashPassword(newPassword);

    const result = await withTransaction(pool, async (client) => {
      const txUserRepo = createUserRepository(client);
      const txSessionRepo = createSessionRepository(client);

      const updatedUser = await txUserRepo.updatePasswordHash({
        userId,
        passwordHash: nextHash,
        authProvider: accountRow.google_id ? 'local+google' : 'local',
        updatedAt: now,
      });

      await txSessionRepo.clearSessionReauth(currentSession.id);
      const revokedCount = await txSessionRepo.deleteOtherSessionsByUserId(userId, currentSession.id);

      return { updatedUser, revokedCount };
    });

    return {
      user: toSafeUser(result.updatedUser, { reauthVerified: false }),
      revokedOtherSessions: result.revokedCount,
    };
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
    startGoogleAuth,
    completeGoogleCallback,
    linkGoogleAccount,
    changePassword,
    setPasswordForGoogleUser,
    getUserById,
    toSafeUser,
  };
}
