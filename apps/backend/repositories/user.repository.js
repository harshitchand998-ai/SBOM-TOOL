/**
 * PostgreSQL repository for user accounts, Google OAuth identity links, and credential updates.
 * Accepts either a pg.Pool or pg.PoolClient so methods compose seamlessly inside transactions.
 *
 * @param {import('pg').Pool | import('pg').PoolClient} db
 */
export function createUserRepository(db) {
  if (!db) throw new Error('PostgreSQL pool or client is required for user repository.');

  async function findByEmail(email) {
    const { rows } = await db.query(
      `SELECT id, name, email, password_hash, google_id, profile_image, auth_provider, email_verified, created_at, updated_at
       FROM users
       WHERE LOWER(email) = LOWER($1)
       LIMIT 1`,
      [email]
    );
    return rows[0] || null;
  }

  async function findByGoogleId(googleId) {
    const { rows } = await db.query(
      `SELECT id, name, email, password_hash, google_id, profile_image, auth_provider, email_verified, created_at, updated_at
       FROM users
       WHERE google_id = $1
       LIMIT 1`,
      [googleId]
    );
    return rows[0] || null;
  }

  async function findById(id) {
    const { rows } = await db.query(
      `SELECT
         id,
         name,
         email,
         (password_hash IS NOT NULL) AS has_password,
         google_id,
         profile_image,
         auth_provider,
         email_verified,
         created_at,
         updated_at
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  }

  async function findByIdWithCredentials(id) {
    const { rows } = await db.query(
      `SELECT id, name, email, password_hash, google_id, profile_image, auth_provider, email_verified, created_at, updated_at
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  }

  async function createUser({
    id,
    name,
    email,
    passwordHash = null,
    googleId = null,
    profileImage = null,
    authProvider = 'local',
    emailVerified = false,
    createdAt,
    updatedAt,
  }) {
    const { rows } = await db.query(
      `INSERT INTO users (
         id, name, email, password_hash, google_id, profile_image, auth_provider, email_verified, created_at, updated_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       RETURNING
         id,
         name,
         email,
         (password_hash IS NOT NULL) AS has_password,
         google_id,
         profile_image,
         auth_provider,
         email_verified,
         created_at,
         updated_at`,
      [id, name, email, passwordHash, googleId, profileImage, authProvider, emailVerified, createdAt, updatedAt]
    );
    return rows[0];
  }

  async function linkGoogleIdentity({ userId, googleId, profileImage = null, authProvider = 'local+google', updatedAt }) {
    const { rows } = await db.query(
      `UPDATE users
       SET google_id = $2,
           profile_image = COALESCE($3, profile_image),
           auth_provider = $4,
           email_verified = TRUE,
           updated_at = $5
       WHERE id = $1
       RETURNING
         id,
         name,
         email,
         (password_hash IS NOT NULL) AS has_password,
         google_id,
         profile_image,
         auth_provider,
         email_verified,
         created_at,
         updated_at`,
      [userId, googleId, profileImage, authProvider, updatedAt]
    );
    return rows[0] || null;
  }

  async function syncGoogleMetadata({ userId, profileImage = null, updatedAt }) {
    const { rows } = await db.query(
      `UPDATE users
       SET profile_image = COALESCE($2, profile_image),
           email_verified = TRUE,
           updated_at = $3
       WHERE id = $1
       RETURNING
         id,
         name,
         email,
         (password_hash IS NOT NULL) AS has_password,
         google_id,
         profile_image,
         auth_provider,
         email_verified,
         created_at,
         updated_at`,
      [userId, profileImage, updatedAt]
    );
    return rows[0] || null;
  }

  async function updatePasswordHash({ userId, passwordHash, authProvider, updatedAt }) {
    const { rows } = await db.query(
      `UPDATE users
       SET password_hash = $2,
           auth_provider = $3,
           updated_at = $4
       WHERE id = $1
       RETURNING
         id,
         name,
         email,
         (password_hash IS NOT NULL) AS has_password,
         google_id,
         profile_image,
         auth_provider,
         email_verified,
         created_at,
         updated_at`,
      [userId, passwordHash, authProvider, updatedAt]
    );
    return rows[0] || null;
  }

  return {
    findByEmail,
    findByGoogleId,
    findById,
    findByIdWithCredentials,
    createUser,
    linkGoogleIdentity,
    syncGoogleMetadata,
    updatePasswordHash,
  };
}
