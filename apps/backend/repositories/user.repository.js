/**
 * PostgreSQL repository for user accounts.
 *
 * @param {import('pg').Pool} pool
 */
export function createUserRepository(pool) {
  if (!pool) throw new Error('PostgreSQL pool is required for user repository.');

  async function findByEmail(email) {
    const { rows } = await pool.query(
      `SELECT id, name, email, password_hash, created_at, updated_at
       FROM users
       WHERE LOWER(email) = LOWER($1)
       LIMIT 1`,
      [email]
    );
    return rows[0] || null;
  }

  async function findById(id) {
    const { rows } = await pool.query(
      `SELECT id, name, email, created_at, updated_at
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  }

  async function createUser({ id, name, email, passwordHash, createdAt, updatedAt }) {
    const { rows } = await pool.query(
      `INSERT INTO users (id, name, email, password_hash, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, name, email, created_at, updated_at`,
      [id, name, email, passwordHash, createdAt, updatedAt]
    );
    return rows[0];
  }

  return {
    findByEmail,
    findById,
    createUser,
  };
}
