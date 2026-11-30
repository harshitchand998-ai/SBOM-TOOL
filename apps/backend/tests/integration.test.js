import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startServer } from '../server.js';
import {
  collectUploadableFixtureFiles,
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(__dirname, '..', '..', '..', 'packages', 'sbom-engine', 'fixtures');

function fixtureFiles(name) {
  return collectUploadableFixtureFiles(path.join(FIXTURES_DIR, name));
}

describe('End-to-end SBOM engine + PostgreSQL integration tests', () => {
  let pgCluster;
  let serverCtx;
  let baseUrl;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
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
            if (pkg.name === 'is-odd' && pkg.version === '3.0.1') {
              return {
                package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem || 'npm' },
                vulnerabilities: [
                  {
                    id: 'GHSA-test-isodd-0001',
                    aliases: ['CVE-2026-90001'],
                    summary: 'Simulated vulnerability in is-odd for integration testing',
                    details: 'Matches installed version 3.0.1 for test verification.',
                    severity: [
                      {
                        type: 'CVSS_V3',
                        score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                      },
                    ],
                    affected: [
                      {
                        package: { ecosystem: 'npm', name: 'is-odd' },
                        ranges: [
                          {
                            type: 'SEMVER',
                            events: [{ introduced: '3.0.0' }, { fixed: '3.0.2' }],
                          },
                        ],
                      },
                    ],
                    references: [
                      { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-test-isodd-0001' },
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
    if (pgCluster) await pgCluster.cleanup();
  });

  it('scans simple-project end-to-end, validates CycloneDX 1.7 SBOM, matches vulnerabilities, and persists JSONB in PostgreSQL', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'SBOM Analyst',
      email: 'analyst@example.com',
      password: 'Password123!',
    });

    const projectRes = await client.request('POST', '/api/projects', {
      json: { name: 'Simple Project Audit', description: 'Phase 2 integration check' },
    });
    const projectId = projectRes.json.project.id;

    const upload = await client.uploadFiles(projectId, fixtureFiles('simple-project'));
    assert.equal(upload.status, 202);
    const scanId = upload.json.scan.id;

    const finalScan = await client.waitForScan(scanId);
    assert.equal(finalScan.status, 'completed');
    assert.ok(finalScan.componentCount >= 2);
    assert.equal(finalScan.vulnerabilityCount, 1);

    const resultsRes = await client.request('GET', `/api/scans/${scanId}/results`);
    assert.equal(resultsRes.status, 200);
    const { results } = resultsRes.json;

    // Real CycloneDX 1.7 BOM
    assert.equal(results.sbom.bomFormat, 'CycloneDX');
    assert.equal(results.sbom.specVersion, '1.7');
    assert.ok(Array.isArray(results.sbom.components));
    assert.ok(results.sbom.components.some((c) => c.name === 'is-odd' && c.version === '3.0.1'));
    assert.equal(JSON.stringify(results).includes('/var/folders/'), false);

    // Vulnerabilities matched via real SemVer checker
    assert.equal(results.vulnerabilities.status, 'completed');
    assert.equal(results.vulnerabilities.findings.length, 1);
    const finding = results.vulnerabilities.findings[0];
    assert.equal(finding.id, 'GHSA-test-isodd-0001');
    assert.equal(finding.packageName, 'is-odd');
    assert.equal(finding.installedVersion, '3.0.1');
    assert.deepEqual(finding.fixedVersions, ['3.0.2']);

    // Project summary updated in PostgreSQL
    const projCheck = await client.request('GET', `/api/projects/${projectId}`);
    assert.equal(projCheck.status, 200);
    assert.equal(projCheck.json.project.totalScans, 1);
    assert.equal(projCheck.json.project.latestScanStatus, 'completed');
  });

  it('scans transitive-project and workspace-with-lockfile-project preserving dependency graphs & workspaces', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'Workspace Auditor',
      email: 'monorepo@example.com',
      password: 'Password123!',
    });

    const p1 = (await client.request('POST', '/api/projects', { json: { name: 'Transitive' } })).json.project;
    const scan1 = await client.uploadFiles(p1.id, fixtureFiles('transitive-project'));
    const done1 = await client.waitForScan(scan1.json.scan.id);
    assert.equal(done1.status, 'completed');
    assert.ok(done1.componentCount >= 3);

    const res1 = (await client.request('GET', `/api/scans/${done1.id}/results`)).json.results;
    assert.equal(res1.report.validation.valid, true);
    assert.ok(Array.isArray(res1.sbom.dependencies) && res1.sbom.dependencies.length > 0);
    assert.ok(res1.anomalies && Array.isArray(res1.anomalies.findings));

    const p2 = (await client.request('POST', '/api/projects', { json: { name: 'Monorepo' } })).json.project;
    const wsEntries = fixtureFiles('workspace-with-lockfile-project');
    assert.ok(wsEntries.some((f) => f.relativePath.includes('packages/pkg-a/package.json')));
    const scan2 = await client.uploadFiles(p2.id, wsEntries);
    const done2 = await client.waitForScan(scan2.json.scan.id);
    assert.equal(done2.status, 'completed');
    const res2 = (await client.request('GET', `/api/scans/${done2.id}/results`)).json.results;
    assert.equal(res2.sbom.specVersion, '1.7');
    assert.equal(res2.report.validation.valid, true);
  });

  it('persists clean failure diagnostics for malformed, lockfile-v1, missing-lockfile, missing-manifest, and yarn uploads', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'Failure Case Tester',
      email: 'failures@example.com',
      password: 'Password123!',
    });
    const project = (await client.request('POST', '/api/projects', { json: { name: 'Broken Projects' } })).json.project;

    const brokenFixtures = [
      'malformed-lockfile-project',
      'lockfile-v1-project',
      'missing-lockfile-project',
      'missing-manifest-project',
      'unsupported-project',
    ];

    for (const fixtureName of brokenFixtures) {
      const files = fixtureFiles(fixtureName);
      assert.ok(files.length > 0, `Expected files in fixture ${fixtureName}`);
      const up = await client.uploadFiles(project.id, files);
      assert.equal(up.status, 202, `Expected 202 queued for ${fixtureName}`);
      const finished = await client.waitForScan(up.json.scan.id);
      assert.equal(finished.status, 'failed', `Expected failed scan for ${fixtureName}`);
      assert.ok(finished.errorMessage && finished.errorMessage.length > 5);

      const results = await client.request('GET', `/api/scans/${finished.id}/results`);
      assert.equal(results.status, 200);
      assert.equal(results.json.results.sbom, null);
    }
  });

  it('retains valid CycloneDX 1.7 SBOM even if OSV vulnerability lookup fails or completes partially', async () => {
    const outageServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { enabled: false },
      scanOptions: {
        queryBatch: async (packages) =>
          packages.map((pkg) => ({
            package: pkg,
            error: 'Simulated OSV upstream outage',
            code: 'OSV_NETWORK_ERROR',
          })),
      },
    });

    try {
      const outageClient = createHttpTestClient(
        `http://127.0.0.1:${outageServer.server.address().port}`
      );
      await outageClient.registerAndLogin({
        name: 'Outage User',
        email: 'outage@example.com',
        password: 'Password123!',
      });
      const proj = (await outageClient.request('POST', '/api/projects', { json: { name: 'Outage Test' } })).json.project;
      const up = await outageClient.uploadFiles(proj.id, fixtureFiles('simple-project'));
      const done = await outageClient.waitForScan(up.json.scan.id);
      assert.equal(done.status, 'completed');
      assert.match(done.errorMessage || '', /OSV vulnerability lookup failed/i);

      const res = await outageClient.request('GET', `/api/scans/${done.id}/results`);
      assert.equal(res.status, 200);
      assert.equal(res.json.results.sbom.specVersion, '1.7');
      assert.equal(res.json.results.vulnerabilities.status, 'failed');
    } finally {
      await outageServer.close();
    }
  });
});
