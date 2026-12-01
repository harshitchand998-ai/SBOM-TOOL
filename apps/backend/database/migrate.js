import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../config/env.js';
import { sanitizeLogMessage } from '../utils/logSanitizer.js';
import { closeDatabase, createDatabasePool } from './connection.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const DEFAULT_MIGRATIONS_DIR = path.join(__dirname, 'migrations');

const MIGRATION_ADVISORY_LOCK_ID = 784512903;

/**
 * Applies pending numbered `.sql` migrations atomically inside a PostgreSQL transaction
 * protected by `pg_advisory_xact_lock`, making concurrent startup safe across both
 * direct PostgreSQL connections and transaction-mode poolers (such as Neon `-pooler`).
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

  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [MIGRATION_ADVISORY_LOCK_ID]);

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version VARCHAR(64) PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    if (!fs.existsSync(migrationsDir)) {
      await client.query('COMMIT');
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

      await client.query(sql);
      await client.query(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, NOW())',
        [version, fileName]
      );
      newlyApplied.push(version);
    }

    await client.query('COMMIT');
    return newlyApplied;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors on broken connections
    }
    throw err;
  } finally {
    client.release();
  }
}

const isDirectExecution = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectExecution) {
  let pool = null;
  try {
    const config = loadConfig();
    const migrationConfig = config.directDatabaseUrl
      ? {
          ...config,
          databaseUrl: config.directDatabaseUrl,
          dbSsl: undefined,
          dbPoolMax: 2,
        }
      : config;
    pool = createDatabasePool(migrationConfig);
    const applied = await runMigrations(pool);
    console.log(
      applied.length > 0
        ? `Applied PostgreSQL migrations: ${applied.join(', ')}`
        : 'PostgreSQL schema is already up to date.'
    );
  } catch (err) {
    console.error(`PostgreSQL migration failed: ${sanitizeLogMessage(err)}`);
    process.exitCode = 1;
  } finally {
    await closeDatabase(pool);
  }
}
