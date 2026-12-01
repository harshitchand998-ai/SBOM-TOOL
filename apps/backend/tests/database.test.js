import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { buildPoolConfig, isPooledPostgresUrl } from '../config/database.js';
import { loadConfig } from '../config/env.js';
import {
  closeDatabase,
  DatabaseError,
  initializeDatabase,
  withTransaction,
} from '../database/connection.js';
import { runMigrations } from '../database/migrate.js';
import { errorHandler } from '../middleware/error.middleware.js';
import { createComparisonRepository } from '../repositories/comparison.repository.js';
import { createProjectRepository } from '../repositories/project.repository.js';
import { createScanRepository } from '../repositories/scan.repository.js';
import { createUserRepository } from '../repositories/user.repository.js';
import { createSessionService } from '../services/session.service.js';
import { sanitizeLogMessage } from '../utils/logSanitizer.js';
import { createIsolatedTestPostgres, resetDatabaseTables, TEST_SECRET } from './helpers/pgTestHarness.js';

describe('PostgreSQL database, schema migrations, and repositories', () => {
  let pgCluster;
  let pool;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
    pool = await initializeDatabase(pgCluster.databaseUrl);
  });

  beforeEach(async () => {
    await resetDatabaseTables(pool);
  });

  after(async () => {
    if (pool) {
      await closeDatabase(pool);
    }
    if (pgCluster) {
      await pgCluster.cleanup();
    }
  });

  it('rejects missing or non-PostgreSQL DATABASE_URL values without leaking secrets', () => {
    assert.throws(() => buildPoolConfig(''), /PostgreSQL DATABASE_URL must be configured/i);
    assert.throws(
      () => buildPoolConfig('sqlite:///tmp/legacy.db'),
      /Unsupported database protocol/i
    );

    const leakedSecret = 'super_secret_pw_998877';
    try {
      buildPoolConfig(`mysql://admin:${leakedSecret}@db.example.com:3306/sbom`);
      assert.fail('Expected non-postgres URL to throw');
    } catch (err) {
      assert.equal(err.message.includes(leakedSecret), false);
    }

    assert.throws(
      () => loadConfig({ skipDotEnv: true, databaseUrl: '' }),
      /DATABASE_URL is required/i
    );
  });

  it('runs migrations idempotently and tracks applied versions in schema_migrations', async () => {
    const firstPass = await runMigrations(pool);
    assert.deepEqual(firstPass, []);

    const { rows } = await pool.query(
      'SELECT version, applied_at FROM schema_migrations ORDER BY version ASC'
    );
    assert.deepEqual(
      rows.map((r) => r.version),
      ['001', '002', '003', '004']
    );

    const tmpMigrations = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-mig-bad-'));
    try {
      fs.writeFileSync(path.join(tmpMigrations, '999_bad.sql'), 'INVALID SQL SYNTAX HERE;', 'utf8');
      await assert.rejects(
        () => runMigrations(pool, tmpMigrations),
        (err) => err?.code === '42601' || /syntax error/i.test(err?.message || '')
      );
      const { rows: afterFailed } = await pool.query(
        'SELECT version FROM schema_migrations ORDER BY version ASC'
      );
      assert.deepEqual(afterFailed.map((r) => r.version), ['001', '002', '003', '004']);
    } finally {
      fs.rmSync(tmpMigrations, { recursive: true, force: true });
    }
  });

  it('enforces case-insensitive unique emails and supports CRUD in user repository', async () => {
    const userRepo = createUserRepository(pool);
    const id1 = crypto.randomUUID();
    const now = new Date().toISOString();

    const created = await userRepo.createUser({
      id: id1,
      name: 'Alice Developer',
      email: 'Alice@Example.com',
      passwordHash: 'scrypt$salt$hash1',
      createdAt: now,
      updatedAt: now,
    });
    assert.equal(created.id, id1);
    assert.equal(created.email, 'Alice@Example.com');

    const byLower = await userRepo.findByEmail('alice@example.com');
    assert.equal(byLower.id, id1);

    await assert.rejects(
      () =>
        userRepo.createUser({
          id: crypto.randomUUID(),
          name: 'Duplicate Alice',
          email: 'ALICE@example.com',
          passwordHash: 'scrypt$salt$hash2',
          createdAt: now,
          updatedAt: now,
        }),
      (err) => err?.code === '23505'
    );
  });

  it('stores HMAC-hashed sessions in PostgreSQL, verifies expiry, and deletes cleanly', async () => {
    const userRepo = createUserRepository(pool);
    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    await userRepo.createUser({
      id: userId,
      name: 'Session User',
      email: 'session@example.com',
      passwordHash: 'scrypt$salt$hash',
      createdAt: now,
      updatedAt: now,
    });

    const sessionService = createSessionService({
      pool,
      sessionSecret: TEST_SECRET,
      sessionTtlMs: 60_000,
    });

    const { rawToken } = await sessionService.createSession(userId);
    const verified = await sessionService.verifySessionToken(rawToken);
    assert.equal(verified.user.id, userId);
    assert.equal(verified.user.email, 'session@example.com');

    const { rows: storedRows } = await pool.query(
      'SELECT token_hash FROM sessions WHERE user_id = $1',
      [userId]
    );
    assert.equal(storedRows.length, 1);
    assert.notEqual(storedRows[0].token_hash, rawToken);

    assert.equal(await sessionService.verifySessionToken(`${rawToken}tamper`), null);

    await sessionService.deleteSessionByToken(rawToken);
    assert.equal(await sessionService.verifySessionToken(rawToken), null);

    const { rawToken: expiredToken } = await sessionService.createSession(userId, -5000);
    assert.equal(await sessionService.verifySessionToken(expiredToken), null);
  });

  it('persists projects, scans, and JSONB scan_results with constraints and cascade delete', async () => {
    const userRepo = createUserRepository(pool);
    const projectRepo = createProjectRepository(pool);
    const scanRepo = createScanRepository(pool);

    const userId = crypto.randomUUID();
    const otherUserId = crypto.randomUUID();
    const now = new Date().toISOString();

    await userRepo.createUser({
      id: userId,
      name: 'Owner One',
      email: 'owner1@example.com',
      passwordHash: 'scrypt$a$b',
      createdAt: now,
      updatedAt: now,
    });
    await userRepo.createUser({
      id: otherUserId,
      name: 'Owner Two',
      email: 'owner2@example.com',
      passwordHash: 'scrypt$c$d',
      createdAt: now,
      updatedAt: now,
    });

    const projectId = crypto.randomUUID();
    await projectRepo.createProject({
      id: projectId,
      userId,
      name: 'Core Platform',
      description: 'Production packages',
      createdAt: now,
      updatedAt: now,
    });

    // Strict ownership checks
    assert.equal(await projectRepo.findByIdAndUser(projectId, otherUserId), null);
    const fetchedProject = await projectRepo.findByIdAndUser(projectId, userId);
    assert.equal(fetchedProject.name, 'Core Platform');

    const scanId = crypto.randomUUID();
    await scanRepo.createPendingScan({
      id: scanId,
      projectId,
      userId,
      createdAt: now,
    });

    assert.equal(await scanRepo.hasActiveScanForProject(projectId, userId), true);

    // Invalid status rejected by CHECK constraint
    await assert.rejects(
      () => pool.query(`UPDATE scans SET status = 'unknown_state' WHERE id = $1`, [scanId]),
      (err) => err?.code === '23514'
    );

    await scanRepo.markRunning(scanId, new Date().toISOString());

    const sbomPayload = { bomFormat: 'CycloneDX', specVersion: '1.7', components: [{ name: 'lodash' }] };
    const vulnPayload = { status: 'completed', findings: [{ id: 'GHSA-1234', packageName: 'lodash' }] };
    const anomalyPayload = { total: 1, findings: [{ type: 'SINGLE_MAINTAINER', component: 'lodash' }] };
    const reportPayload = { scan: { status: 'complete' }, sbom: sbomPayload };

    await scanRepo.saveCompletedScanResult({
      scanId,
      status: 'completed',
      errorMessage: null,
      componentCount: 1,
      vulnerabilityCount: 1,
      anomalyCount: 1,
      completedAt: new Date().toISOString(),
      resultId: crypto.randomUUID(),
      sbomJson: sbomPayload,
      vulnerabilityJson: vulnPayload,
      anomalyJson: anomalyPayload,
      reportJson: reportPayload,
    });

    assert.equal(await scanRepo.hasActiveScanForProject(projectId, userId), false);

    // Duplicate scan_results per scan rejected by UNIQUE constraint
    await assert.rejects(
      () =>
        pool.query(
          `INSERT INTO scan_results (id, scan_id, created_at) VALUES ($1, $2, NOW())`,
          [crypto.randomUUID(), scanId]
        ),
      (err) => err?.code === '23505'
    );

    const resultsRow = await scanRepo.findResultsByScanIdAndUser(scanId, userId);
    assert.equal(resultsRow.status, 'completed');
    assert.deepEqual(resultsRow.sbom_json, sbomPayload);
    assert.deepEqual(resultsRow.vulnerability_json, vulnPayload);
    assert.deepEqual(resultsRow.anomaly_json, anomalyPayload);
    assert.deepEqual(resultsRow.report_json, reportPayload);

    // Verify list aggregation on project
    const projectList = await projectRepo.listByUser(userId);
    assert.equal(projectList.length, 1);
    assert.equal(Number(projectList[0].scan_count), 1);
    assert.equal(projectList[0].latest_scan_status, 'completed');

    // Cascade delete project -> scans -> scan_results
    const deleted = await projectRepo.deleteByIdAndUser(projectId, userId);
    assert.equal(deleted, true);

    const { rows: remainingScans } = await pool.query('SELECT id FROM scans WHERE id = $1', [scanId]);
    const { rows: remainingResults } = await pool.query(
      'SELECT id FROM scan_results WHERE scan_id = $1',
      [scanId]
    );
    assert.equal(remainingScans.length, 0);
    assert.equal(remainingResults.length, 0);
  });

  it('rolls back failed withTransaction callbacks without leaving partial data', async () => {
    const projectId = crypto.randomUUID();
    const userId = crypto.randomUUID();
    await pool.query(
      `INSERT INTO users (id, name, email, password_hash, created_at, updated_at)
       VALUES ($1, 'Tx', 'tx@example.com', 'h', NOW(), NOW())`,
      [userId]
    );

    await assert.rejects(
      () =>
        withTransaction(pool, async (client) => {
          await client.query(
            `INSERT INTO projects (id, user_id, name, description, created_at, updated_at)
             VALUES ($1, $2, 'Rollback Project', NULL, NOW(), NOW())`,
            [projectId, userId]
          );
          throw new Error('Simulated mid-transaction failure');
        }),
      /Simulated mid-transaction failure/
    );

    const { rows } = await pool.query('SELECT id FROM projects WHERE id = $1', [projectId]);
    assert.equal(rows.length, 0);
  });

  it('stores scan_comparisons JSONB with self-compare check, upsert, and cascade delete and recovers stuck scans', async () => {
    const userRepo = createUserRepository(pool);
    const projectRepo = createProjectRepository(pool);
    const scanRepo = createScanRepository(pool);
    const cmpRepo = createComparisonRepository(pool);

    const userId = crypto.randomUUID();
    const projectId = crypto.randomUUID();
    const now = new Date().toISOString();

    await userRepo.createUser({
      id: userId,
      name: 'Compare DB',
      email: 'cmpdb@example.com',
      passwordHash: 'scrypt$a$b',
      createdAt: now,
      updatedAt: now,
    });
    await projectRepo.createProject({
      id: projectId,
      userId,
      name: 'Compare Project',
      description: null,
      createdAt: now,
      updatedAt: now,
    });

    const scan1 = crypto.randomUUID();
    const scan2 = crypto.randomUUID();
    const scanPending = crypto.randomUUID();
    await scanRepo.createPendingScan({ id: scan1, projectId, userId, createdAt: now });
    await scanRepo.createPendingScan({ id: scan2, projectId, userId, createdAt: now });
    await scanRepo.createPendingScan({ id: scanPending, projectId, userId, createdAt: now });

    await scanRepo.saveCompletedScanResult({
      scanId: scan1,
      status: 'completed',
      componentCount: 1,
      vulnerabilityCount: 0,
      anomalyCount: 0,
      completedAt: now,
      resultId: crypto.randomUUID(),
      sbomJson: { bomFormat: 'CycloneDX', specVersion: '1.7', components: [] },
      vulnerabilityJson: null,
      anomalyJson: null,
      reportJson: {},
    });
    await scanRepo.saveCompletedScanResult({
      scanId: scan2,
      status: 'completed',
      componentCount: 2,
      vulnerabilityCount: 0,
      anomalyCount: 0,
      completedAt: now,
      resultId: crypto.randomUUID(),
      sbomJson: { bomFormat: 'CycloneDX', specVersion: '1.7', components: [] },
      vulnerabilityJson: null,
      anomalyJson: null,
      reportJson: {},
    });

    // Repository interrupted-scan recovery leaves completed rows untouched
    const recovered = await scanRepo.recoverInterruptedScans(now, 'Interrupted by test reboot');
    assert.deepEqual(recovered.map((r) => r.id), [scanPending]);
    assert.equal((await scanRepo.findByIdAndUser(scan1, userId)).status, 'completed');
    assert.equal((await scanRepo.recoverInterruptedScans(now, 'Second run')).length, 0);

    // Self-compare violates CHECK constraint (source_scan_id <> target_scan_id)
    await assert.rejects(
      () =>
        cmpRepo.upsertComparison({
          id: crypto.randomUUID(),
          userId,
          projectId,
          sourceScanId: scan1,
          targetScanId: scan1,
          summary: { added: 0, removed: 0, changed: 0, unchanged: 0 },
          comparisonJson: { status: 'completed' },
          createdAt: now,
        }),
      (err) => err?.code === '23514'
    );

    const saved = await cmpRepo.upsertComparison({
      id: crypto.randomUUID(),
      userId,
      projectId,
      sourceScanId: scan1,
      targetScanId: scan2,
      summary: { added: 1, removed: 0, changed: 1, unchanged: 0 },
      comparisonJson: { status: 'completed', added: [{ name: 'ms' }], removed: [], changed: [], unchanged: [] },
      createdAt: now,
    });
    assert.equal(saved.added_count, 1);

    const list = await cmpRepo.listByProjectAndUser(projectId, userId);
    assert.equal(list.length, 1);

    // Deleting scan2 cascades removal of comparison row
    await pool.query('DELETE FROM scans WHERE id = $1', [scan2]);
    assert.equal(await cmpRepo.findByIdAndUser(saved.id, userId), null);
  });

  it('supports Neon pooled and direct DATABASE_URL parsing, SSL flags, PgBouncer safety, and secret sanitization', () => {
    const neonPooled =
      'postgresql://neondb_owner:neon_secret_pw@ep-cool-rain-12345-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require';
    const neonDirect =
      'postgresql://neondb_owner:neon_secret_pw@ep-cool-rain-12345.us-east-2.aws.neon.tech/neondb?sslmode=verify-full';

    assert.equal(isPooledPostgresUrl(new URL(neonPooled)), true);
    assert.equal(isPooledPostgresUrl(new URL(neonDirect)), false);

    const neonCfg = loadConfig({
      skipDotEnv: true,
      nodeEnv: 'production',
      sessionSecret: 'prod_secret_at_least_32_characters_long_for_neon_tests',
      databaseUrl: neonPooled,
      directDatabaseUrl: neonDirect,
      dbPoolMax: 12,
      dbConnectionTimeoutMs: 20_000,
    });

    assert.equal(neonCfg.dbSsl, true);
    assert.equal(neonCfg.dbSslRejectUnauthorized, true);
    assert.equal(neonCfg.directDatabaseUrl, neonDirect);
    assert.equal(neonCfg.dbConnectionTimeoutMs, 20_000);

    const pooledPoolCfg = buildPoolConfig(neonCfg);
    assert.equal(pooledPoolCfg.connectionString, neonPooled);
    assert.deepEqual(pooledPoolCfg.ssl, { rejectUnauthorized: true });
    assert.equal(pooledPoolCfg.max, 12);
    assert.equal(pooledPoolCfg.connectionTimeoutMillis, 20_000);
    assert.equal(pooledPoolCfg.keepAlive, true);
    assert.equal(pooledPoolCfg.query_timeout, 30_000);
    // Must NOT emit startup `statement_timeout` through Neon PgBouncer `-pooler`
    assert.equal(pooledPoolCfg.statement_timeout, undefined);

    // Direct URI preserves startup statement_timeout alongside TLS verification
    const directPoolCfg = buildPoolConfig(neonDirect);
    assert.deepEqual(directPoolCfg.ssl, { rejectUnauthorized: true });
    assert.equal(directPoolCfg.statement_timeout, 30_000);
    assert.equal(directPoolCfg.query_timeout, 30_000);

    // Explicitly unverified TLS strips conflicting `sslmode=require` so pg honors rejectUnauthorized=false
    const unverifiedCfg = buildPoolConfig({
      databaseUrl: neonPooled,
      dbSsl: true,
      dbSslRejectUnauthorized: false,
    });
    assert.deepEqual(unverifiedCfg.ssl, { rejectUnauthorized: false });
    assert.equal(unverifiedCfg.connectionString.includes('sslmode='), false);

    // DIRECT_DATABASE_URL validation never leaks password
    const leaked = 'direct_pw_never_leak_999';
    assert.throws(
      () =>
        loadConfig({
          skipDotEnv: true,
          databaseUrl: neonPooled,
          directDatabaseUrl: `mysql://admin:${leaked}@host.neon.tech/neondb`,
        }),
      (err) => /DIRECT_DATABASE_URL|Unsupported database protocol/i.test(err.message) && !err.message.includes(leaked)
    );

    const sanitized = sanitizeLogMessage(`Connect error for ${neonPooled}`);
    assert.equal(sanitized.includes('neon_secret_pw'), false);
    assert.equal(sanitized.includes('***@'), true);
  });

  it('connects over real encrypted PostgreSQL TLS, runs fresh migrations, verifies tables/indexes, and pools concurrently', async () => {
    const tlsCluster = await createIsolatedTestPostgres({ ssl: true });
    let tlsPool = null;
    try {
      // Non-SSL connection must be rejected by hostssl PostgreSQL cluster
      await assert.rejects(
        () => initializeDatabase(`${tlsCluster.databaseUrl}?sslmode=disable`, { runMigrations: false }),
        (err) => err instanceof DatabaseError && !err.message.includes('postgres@')
      );

      // Strict cert validation must reject untrusted self-signed cert
      await assert.rejects(
        () =>
          initializeDatabase({
            databaseUrl: `${tlsCluster.databaseUrl}?sslmode=require`,
            dbSsl: true,
            dbSslRejectUnauthorized: true,
            dbConnectionTimeoutMs: 5000,
          }),
        (err) => err instanceof DatabaseError
      );

      // Encrypted TLS connection succeeds and uses directDatabaseUrl for fresh schema migrations 001-004 + SELECT ssl_is_used()
      tlsPool = await initializeDatabase({
        databaseUrl: `${tlsCluster.databaseUrl}?sslmode=require&application_name=runtime`,
        directDatabaseUrl: `${tlsCluster.databaseUrl}?sslmode=require`,
        dbSsl: true,
        dbSslRejectUnauthorized: false,
        dbPoolMax: 4,
      });

      const sslCheck = await tlsPool.query(
        'SELECT ssl AS using_ssl, version AS tls_version FROM pg_stat_ssl WHERE pid = pg_backend_pid()'
      );
      assert.equal(sslCheck.rows[0]?.using_ssl, true);
      assert.match(String(sslCheck.rows[0]?.tls_version || ''), /^TLSv/i);

      const tablesRes = await tlsPool.query(
        `SELECT table_name
         FROM information_schema.tables
         WHERE table_schema = 'public'
         ORDER BY table_name ASC`
      );
      assert.deepEqual(
        tablesRes.rows.map((r) => r.table_name),
        ['projects', 'scan_comparisons', 'scan_results', 'scans', 'schema_migrations', 'sessions', 'users']
      );

      const idxRes = await tlsPool.query(
        `SELECT indexname
         FROM pg_indexes
         WHERE schemaname = 'public' AND indexname LIKE 'idx_%'
         ORDER BY indexname ASC`
      );
      assert.deepEqual(idxRes.rows.map((r) => r.indexname), [
        'idx_projects_user_id',
        'idx_projects_user_updated',
        'idx_scan_comparisons_pair',
        'idx_scan_comparisons_project_created',
        'idx_scan_comparisons_source_scan',
        'idx_scan_comparisons_target_scan',
        'idx_scan_results_scan_id',
        'idx_scans_project_created',
        'idx_scans_status',
        'idx_scans_user_created',
        'idx_sessions_expires_at',
        'idx_sessions_token_hash',
        'idx_sessions_user_id',
        'idx_users_auth_provider',
        'idx_users_email_lower',
        'idx_users_google_id',
      ]);

      // Exercise concurrent pooled queries safely
      const concurrent = await Promise.all(
        Array.from({ length: 8 }, (_, idx) => tlsPool.query('SELECT $1::int AS n, pg_backend_pid() AS pid', [idx]))
      );
      assert.equal(concurrent.length, 8);
      assert.deepEqual(
        concurrent.map((r) => r.rows[0].n),
        [0, 1, 2, 3, 4, 5, 6, 7]
      );
    } finally {
      await closeDatabase(tlsPool);
      await tlsCluster.cleanup();
    }
  });

  it('maps transient PostgreSQL availability and query timeout errors to safe HTTP 503/504 responses', () => {
    function captureErrorResponse(err) {
      const payload = {};
      const res = {
        headersSent: false,
        statusCode: 200,
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(body) {
          Object.assign(payload, body);
          return this;
        },
      };
      errorHandler(err, {}, res, () => {});
      return { status: res.statusCode, body: payload };
    }

    const adminShutdown = captureErrorResponse(Object.assign(new Error('terminating connection due to administrator command'), { code: '57P01' }));
    assert.equal(adminShutdown.status, 503);
    assert.equal(adminShutdown.body.code, 'DATABASE_UNAVAILABLE');

    const dbErr = captureErrorResponse(new DatabaseError('connection terminated unexpectedly'));
    assert.equal(dbErr.status, 503);
    assert.equal(dbErr.body.code, 'DATABASE_UNAVAILABLE');

    const canceled = captureErrorResponse(Object.assign(new Error('canceling statement due to statement timeout'), { code: '57014' }));
    assert.equal(canceled.status, 504);
    assert.equal(canceled.body.code, 'QUERY_TIMEOUT');
  });
});
