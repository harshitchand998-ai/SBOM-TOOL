import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { initializeDatabase, closeDatabase } from '../database/connection.js';
import { startServer } from '../server.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

function makeProjectManifests({ name = 'demo-app', version = '1.0.0', deps }) {
  const pkgJson = JSON.stringify({
    name,
    version,
    dependencies: Object.fromEntries(Object.entries(deps).map(([k, v]) => [k, v])),
  });

  const packages = {
    '': {
      name,
      version,
      dependencies: Object.fromEntries(Object.entries(deps).map(([k, v]) => [k, v])),
    },
  };

  for (const [depName, depVer] of Object.entries(deps)) {
    packages[`node_modules/${depName}`] = {
      version: depVer,
      resolved: `https://registry.npmjs.org/${depName}/-/${depName}-${depVer}.tgz`,
      integrity: `sha512-${Buffer.from(`${depName}@${depVer}`).toString('base64')}`,
    };
  }

  const lockJson = JSON.stringify({
    name,
    version,
    lockfileVersion: 3,
    requires: true,
    packages,
  });

  return [
    { relativePath: 'package.json', data: pkgJson },
    { relativePath: 'package-lock.json', data: lockJson },
  ];
}

describe('Phase 3: Scan recovery, SBOM comparison, report downloads, and partial OSV handling', () => {
  let pgCluster;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
  });

  after(async () => {
    if (pgCluster) await pgCluster.cleanup();
  });

  it('recovers interrupted pending/running scans on startup while preserving completed/failed scans', async () => {
    const seedPool = await initializeDatabase(pgCluster.databaseUrl);
    const userId = crypto.randomUUID();
    const projectId = crypto.randomUUID();
    const pendingId = crypto.randomUUID();
    const runningId = crypto.randomUUID();
    const completedId = crypto.randomUUID();
    const oldFailedId = crypto.randomUUID();

    try {
      await resetDatabaseTables(seedPool);
      const t0 = new Date(Date.now() - 120_000).toISOString();
      const tDone = new Date(Date.now() - 60_000).toISOString();

      await seedPool.query(
        `INSERT INTO users (id, name, email, password_hash, created_at, updated_at)
         VALUES ($1, 'Recovery Tester', 'recover@example.com', 'scrypt$a$b', $2, $2)`,
        [userId, t0]
      );
      await seedPool.query(
        `INSERT INTO projects (id, user_id, name, description, created_at, updated_at)
         VALUES ($1, $2, 'Recovery Proj', NULL, $3, $3)`,
        [projectId, userId, t0]
      );

      await seedPool.query(
        `INSERT INTO scans (id, project_id, user_id, status, error_message, component_count, vulnerability_count, anomaly_count, created_at, started_at, completed_at)
         VALUES
           ($1, $2, $3, 'pending', NULL, 0, 0, 0, $4, NULL, NULL),
           ($5, $2, $3, 'running', NULL, 0, 0, 0, $4, $4, NULL),
           ($6, $2, $3, 'completed', NULL, 3, 0, 0, $4, $4, $7),
           ($8, $2, $3, 'failed', 'Original malformed lockfile error', 0, 0, 0, $4, $4, $7)`,
        [pendingId, projectId, userId, t0, runningId, completedId, tDone, oldFailedId]
      );
    } finally {
      await closeDatabase(seedPool);
    }

    // Boot #1 triggers startup recovery
    const server1 = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { enabled: false },
    });

    try {
      const { rows } = await server1.pool.query(
        'SELECT id, status, error_message, completed_at FROM scans WHERE project_id = $1',
        [projectId]
      );
      const byId = new Map(rows.map((r) => [r.id, r]));

      assert.equal(byId.get(pendingId).status, 'failed');
      assert.match(byId.get(pendingId).error_message, /interrupted by server restart/i);
      assert.ok(byId.get(pendingId).completed_at);

      assert.equal(byId.get(runningId).status, 'failed');
      assert.match(byId.get(runningId).error_message, /interrupted by server restart/i);
      assert.ok(byId.get(runningId).completed_at);

      assert.equal(byId.get(completedId).status, 'completed');
      assert.equal(byId.get(completedId).error_message, null);

      assert.equal(byId.get(oldFailedId).status, 'failed');
      assert.equal(byId.get(oldFailedId).error_message, 'Original malformed lockfile error');
    } finally {
      await server1.close();
    }

    // Boot #2 verifies idempotency
    const server2 = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { enabled: false },
    });
    try {
      const recoveredAgain = await server2.app.locals.scanService.recoverInterruptedScans();
      assert.equal(recoveredAgain.length, 0);
    } finally {
      await server2.close();
    }
  });

  describe('SBOM comparison API, persisted report downloads, and partial OSV preservation', () => {
    let serverCtx;
    let baseUrl;

    before(async () => {
      serverCtx = await startServer({
        skipDotEnv: true,
        nodeEnv: 'test',
        host: '127.0.0.1',
        port: 0,
        databaseUrl: pgCluster.databaseUrl,
        sessionSecret: TEST_SECRET,
        rateLimitOptions: { enabled: false },
        scanOptions: {
          queryBatch: async (packages) =>
            packages.map((pkg) => {
              if (pkg.name === 'fail-partial') {
                return {
                  package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem || 'npm' },
                  error: 'Simulated partial OSV failure for package',
                  code: 'NETWORK_ERROR',
                };
              }
              if (pkg.name === 'lodash' && pkg.version === '4.17.20') {
                return {
                  package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem || 'npm' },
                  vulnerabilities: [
                    {
                      id: 'GHSA-35jh-r3h4-6jhm',
                      aliases: ['CVE-2021-23337'],
                      summary: 'Command Injection in lodash',
                      details: 'Simulated test match for lodash 4.17.20.',
                      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
                      affected: [
                        {
                          package: { ecosystem: 'npm', name: 'lodash' },
                          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
                        },
                      ],
                    },
                  ],
                };
              }
              return {
                package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem || 'npm' },
                vulnerabilities: [],
              };
            }),
        },
      });
      baseUrl = `http://127.0.0.1:${serverCtx.server.address().port}`;
    });

    beforeEach(async () => {
      await resetDatabaseTables(serverCtx.pool);
    });

    after(async () => {
      if (serverCtx) await serverCtx.close();
    });

    it('compares two completed scans, persists comparison in PostgreSQL, and enforces validation & ownership', async () => {
      const userA = createHttpTestClient(baseUrl);
      await userA.registerAndLogin({
        name: 'Compare Owner',
        email: 'compareA@example.com',
        password: 'Password123!',
      });

      const userB = createHttpTestClient(baseUrl);
      await userB.registerAndLogin({
        name: 'Other User',
        email: 'compareB@example.com',
        password: 'Password123!',
      });

      const proj1 = (await userA.request('POST', '/api/projects', { json: { name: 'service ../api"v1' } })).json.project;
      const proj2 = (await userA.request('POST', '/api/projects', { json: { name: 'Second Service' } })).json.project;

      // Scan 1: lodash@4.17.20 + is-odd@3.0.1 + unchanged@1.0.0
      const up1 = await userA.uploadFiles(
        proj1.id,
        makeProjectManifests({
          name: 'service-api',
          version: '1.0.0',
          deps: { lodash: '4.17.20', 'is-odd': '3.0.1', 'mime-types': '2.1.35' },
        })
      );
      const scan1 = await userA.waitForScan(up1.json.scan.id);
      assert.equal(scan1.status, 'completed');

      // Scan 2: upgrade lodash -> 4.17.21, add ms@2.1.3, remove is-odd, keep mime-types@2.1.35
      const up2 = await userA.uploadFiles(
        proj1.id,
        makeProjectManifests({
          name: 'service-api',
          version: '1.1.0',
          deps: { lodash: '4.17.21', ms: '2.1.3', 'mime-types': '2.1.35' },
        })
      );
      const scan2 = await userA.waitForScan(up2.json.scan.id);
      assert.equal(scan2.status, 'completed');

      // Scan 3 in different project
      const upOtherProj = await userA.uploadFiles(
        proj2.id,
        makeProjectManifests({ name: 'other', version: '1.0.0', deps: { ms: '2.1.3' } })
      );
      const scanOtherProj = await userA.waitForScan(upOtherProj.json.scan.id);

      // Failed scan in proj1
      const upFailed = await userA.uploadFiles(proj1.id, [
        { relativePath: 'package-lock.json', data: '{"invalid' },
      ]);
      const failedScan = await userA.waitForScan(upFailed.json.scan.id);
      assert.equal(failedScan.status, 'failed');

      // Valid comparison scan1 -> scan2
      const cmpRes = await userA.request('POST', `/api/scans/${scan1.id}/compare`, {
        json: { targetScanId: scan2.id },
      });
      assert.equal(cmpRes.status, 200);
      const cmp = cmpRes.json.comparison;
      assert.equal(cmp.projectId, proj1.id);
      assert.equal(cmp.sourceScanId, scan1.id);
      assert.equal(cmp.targetScanId, scan2.id);
      assert.equal(cmp.summary.added, 1);
      assert.equal(cmp.summary.removed, 1);
      assert.equal(cmp.summary.changed, 1);
      assert.equal(cmp.summary.unchanged, 1);

      assert.equal(cmp.added[0].name, 'ms');
      assert.equal(cmp.added[0].version, '2.1.3');
      assert.equal(cmp.removed[0].name, 'is-odd');
      assert.equal(cmp.changed[0].name, 'lodash');
      assert.equal(cmp.changed[0].changeType, 'upgrade');
      assert.equal(cmp.changed[0].previousVersion, '4.17.20');
      assert.equal(cmp.changed[0].currentVersion, '4.17.21');
      assert.equal(cmp.unchanged[0].name, 'mime-types');

      // Persisted in PostgreSQL & list endpoint
      const listRes = await userA.request('GET', `/api/projects/${proj1.id}/comparisons`);
      assert.equal(listRes.status, 200);
      assert.equal(listRes.json.comparisons.length, 1);
      assert.equal(listRes.json.comparisons[0].id, cmp.id);

      // Validation errors
      assert.equal(
        (await userA.request('POST', `/api/scans/${scan1.id}/compare`, { json: { targetScanId: scan1.id } })).status,
        400
      );
      assert.equal(
        (await userA.request('POST', `/api/scans/${scan1.id}/compare`, { json: { targetScanId: scanOtherProj.id } })).status,
        400
      );
      assert.equal(
        (await userA.request('POST', `/api/scans/${scan1.id}/compare`, { json: { targetScanId: failedScan.id } })).status,
        409
      );
      assert.equal(
        (await userA.request('POST', '/api/scans/bad-uuid/compare', { json: { targetScanId: scan2.id } })).status,
        400
      );

      // Cross-user & unauthenticated isolation
      assert.equal(
        (await userB.request('POST', `/api/scans/${scan1.id}/compare`, { json: { targetScanId: scan2.id } })).status,
        404
      );
      const anon = createHttpTestClient(baseUrl);
      assert.equal(
        (await anon.request('POST', `/api/scans/${scan1.id}/compare`, { json: { targetScanId: scan2.id } })).status,
        401
      );
    });

    it('serves persisted sbom, vulnerabilities, anomalies, and report downloads with safe filenames and preserves partial OSV state', async () => {
      const userA = createHttpTestClient(baseUrl);
      await userA.registerAndLogin({
        name: 'Download Tester',
        email: 'downloadA@example.com',
        password: 'Password123!',
      });
      const userB = createHttpTestClient(baseUrl);
      await userB.registerAndLogin({
        name: 'Download Intruder',
        email: 'downloadB@example.com',
        password: 'Password123!',
      });

      const projRes = await userA.request('POST', '/api/projects', {
        json: { name: '../Evil"Project/..\\Name' },
      });
      assert.equal(projRes.status, 201);
      const proj = projRes.json.project;

      // Scan with 1 succeeding package (lodash@4.17.20 -> CVE) and 1 failing package (fail-partial -> NETWORK_ERROR)
      const up = await userA.uploadFiles(
        proj.id,
        makeProjectManifests({
          name: 'partial-osv-app',
          version: '2.0.0',
          deps: { lodash: '4.17.20', 'fail-partial': '1.0.0' },
        })
      );
      const done = await userA.waitForScan(up.json.scan.id);
      assert.equal(done.status, 'completed');
      assert.match(done.errorMessage || '', /partial/i);

      for (const artifact of ['sbom', 'vulnerabilities', 'anomalies', 'report']) {
        const res = await userA.request('GET', `/api/scans/${done.id}/download/${artifact}`);
        assert.equal(res.status, 200, `Expected 200 for ${artifact} download`);
        assert.match(res.headers.get('content-type') || '', /application\/json/i);
        const disp = res.headers.get('content-disposition') || '';
        assert.match(disp, /^attachment; filename="[a-zA-Z0-9._-]+"$/);
        assert.equal(disp.includes('..'), false);
        assert.ok(res.json && typeof res.json === 'object');
      }

      const sbomDl = await userA.request('GET', `/api/scans/${done.id}/download/sbom`);
      assert.equal(sbomDl.json.bomFormat, 'CycloneDX');
      assert.equal(sbomDl.json.specVersion, '1.7');

      const vulnDl = await userA.request('GET', `/api/scans/${done.id}/download/vulnerabilities`);
      assert.equal(vulnDl.json.status, 'partial');
      assert.equal(vulnDl.json.findings.length, 1);
      assert.equal(vulnDl.json.errors.length, 1);

      // Failed scan: sbom download unavailable (404), diagnostic report downloadable (200)
      const badUp = await userA.uploadFiles(proj.id, [{ relativePath: 'package.json', data: '{}' }]);
      const failed = await userA.waitForScan(badUp.json.scan.id);
      assert.equal(failed.status, 'failed');
      assert.equal((await userA.request('GET', `/api/scans/${failed.id}/download/sbom`)).status, 404);
      assert.equal((await userA.request('GET', `/api/scans/${failed.id}/download/report`)).status, 200);

      // Invalid type, cross-user, and unauthenticated rejections
      assert.equal((await userA.request('GET', `/api/scans/${done.id}/download/secrets`)).status, 400);
      assert.equal((await userB.request('GET', `/api/scans/${done.id}/download/sbom`)).status, 404);
      const anon = createHttpTestClient(baseUrl);
      assert.equal((await anon.request('GET', `/api/scans/${done.id}/download/sbom`)).status, 401);
    });
  });
});
