import pg from 'pg';
import { buildPoolConfig } from '../config/database.js';
import { DEFAULT_MIGRATIONS_DIR, runMigrations } from './migrate.js';

const { Pool } = pg;

/**
 * Structured error thrown on PostgreSQL connection, query, or migration failures.
 */
export class DatabaseError extends Error {
  constructor(message, cause = null) {
    super(message);
    this.name = 'DatabaseError';
    this.cause = cause;
  }
}

/**
 * Creates a configured PostgreSQL `pg.Pool` instance.
 *
 * @param {object|string} configOrUrl
 * @returns {import('pg').Pool}
 */
export function createDatabasePool(configOrUrl) {
  const poolConfig = buildPoolConfig(configOrUrl);
  const pool = new Pool(poolConfig);

  pool.on('error', (err) => {
    console.error('[backend:db] Unexpected idle client error:', err?.message || 'PostgreSQL pool error');
  });

  return pool;
}

/**
 * Executes an async callback inside a PostgreSQL transaction (`BEGIN` / `COMMIT` / `ROLLBACK`).
 *
 * @template T
 * @param {import('pg').Pool} pool
 * @param {(client: import('pg').PoolClient) => Promise<T>} callback
 * @returns {Promise<T>}
 */
export async function withTransaction(pool, callback) {
  if (!pool) {
    throw new DatabaseError('Database pool is required for transactional execution.');
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await callback(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors after primary failure
    }
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Initializes PostgreSQL pool connectivity and runs pending SQL migrations.
 *
 * @param {object|string} configOrUrl
 * @param {object} [options={}]
 * @returns {Promise<import('pg').Pool>}
 */
export async function initializeDatabase(configOrUrl, options = {}) {
  let pool = null;

  try {
    pool = createDatabasePool(configOrUrl);
    await pool.query('SELECT 1 AS ok');

    if (options.runMigrations !== false) {
      await runMigrations(pool, options.migrationsDir || DEFAULT_MIGRATIONS_DIR);
    }

    return pool;
  } catch (err) {
    if (pool) {
      try {
        await pool.end();
      } catch {
        // ignore close errors during failed initialization
      }
    }
    if (err instanceof DatabaseError) throw err;
    throw new DatabaseError(`Failed to initialize PostgreSQL database: ${err.message}`, err);
  }
}

/**
 * Gracefully drains and closes a PostgreSQL pool.
 *
 * @param {import('pg').Pool|null} pool
 */
export async function closeDatabase(pool) {
  if (!pool) return;
  try {
    await pool.end();
  } catch (err) {
    throw new DatabaseError(`Failed to close PostgreSQL pool cleanly: ${err.message}`, err);
  }
}

export { DEFAULT_MIGRATIONS_DIR, runMigrations };
