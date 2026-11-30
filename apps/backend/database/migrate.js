import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../config/env.js';
import { closeDatabase, createDatabasePool } from './connection.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const DEFAULT_MIGRATIONS_DIR = path.join(__dirname, 'migrations');

const MIGRATION_ADVISORY_LOCK_ID = 784512903;

/**
 * Applies pending numbered `.sql` migrations inside PostgreSQL transactions
 * protected by an advisory lock to prevent concurrent startup races.
 *
 * @param {import('pg').Pool} pool
 * @param {string} [migrationsDir=DEFAULT_MIGRATIONS_DIR]
 * @returns {Promise<string[]>} Applied migration version numbers.
 */
export async function runMigrations(pool, migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  if (!pool) {
    throw new Error('PostgreSQL pool is required to run migrations.');
  }

  const client = await pool.connect();
  let lockAcquired = false;

  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_ID]);
    lockAcquired = true;

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version VARCHAR(64) PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    if (!fs.existsSync(migrationsDir)) {
      return [];
    }

    const migrationFiles = fs
      .readdirSync(migrationsDir)
      .filter((file) => /^\d+.*\.sql$/i.test(file))
      .sort((a, b) => a.localeCompare(b));

    const { rows } = await client.query('SELECT version FROM schema_migrations');
    const appliedSet = new Set(rows.map((r) => r.version));

    const newlyApplied = [];

    for (const fileName of migrationFiles) {
      const version = fileName.split('_')[0];
      if (appliedSet.has(version)) continue;

      const fullPath = path.join(migrationsDir, fileName);
      const sql = fs.readFileSync(fullPath, 'utf8');

      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, NOW())',
          [version, fileName]
        );
        await client.query('COMMIT');
        newlyApplied.push(version);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }

    return newlyApplied;
  } finally {
    if (lockAcquired) {
      try {
        await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_ID]);
      } catch {
        // ignore unlock failures on broken connection
      }
    }
    client.release();
  }
}

const isDirectExecution = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectExecution) {
  let pool = null;
  try {
    const config = loadConfig();
    pool = createDatabasePool(config);
    const applied = await runMigrations(pool);
    console.log(
      applied.length > 0
        ? `Applied PostgreSQL migrations: ${applied.join(', ')}`
        : 'PostgreSQL schema is already up to date.'
    );
  } catch (err) {
    console.error(`PostgreSQL migration failed: ${err.message}`);
    process.exitCode = 1;
  } finally {
    await closeDatabase(pool);
  }
}
