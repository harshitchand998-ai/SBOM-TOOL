import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, it } from 'node:test';
import { startServer } from '../../server.js';
import {
  collectUploadableFixtureFiles,
  createHttpTestClient,
  createIsolatedTestPostgres,
  TEST_SECRET,
} from '../helpers/pgTestHarness.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SIMPLE_FIXTURE_DIR = path.resolve(__dirname, '..', '..', '..', '..', 'packages', 'sbom-engine', 'fixtures', 'simple-project');

describe('Controlled live OSV.dev integration test over PostgreSQL backend', () => {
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
      scanTimeoutMs: 35000,
      rateLimitOptions: { enabled: false },
    });
    baseUrl = `http://127.0.0.1:${serverCtx.server.address().port}`;
  });

  after(async () => {
    if (serverCtx) await serverCtx.close();
    if (pgCluster) await pgCluster.cleanup();
  });

  it('executes a real unmocked OSV.dev scan and persists validated CycloneDX 1.7 SBOM & OSV status', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'Live OSV User',
      email: 'liveosv@example.com',
      password: 'Password123!',
    });

    const proj = (
      await client.request('POST', '/api/projects', {
        json: { name: 'Live OSV Verification' },
      })
    ).json.project;

    const files = collectUploadableFixtureFiles(SIMPLE_FIXTURE_DIR);
    const up = await client.uploadFiles(proj.id, files);
    assert.equal(up.status, 202);

    const done = await client.waitForScan(up.json.scan.id, { timeoutMs: 30000 });
    assert.equal(done.status, 'completed');

    const res = await client.request('GET', `/api/scans/${done.id}/results`);
    assert.equal(res.status, 200);
    assert.equal(res.json.results.sbom.bomFormat, 'CycloneDX');
    assert.equal(res.json.results.sbom.specVersion, '1.7');
    assert.equal(res.json.results.vulnerabilities.status, 'completed');
    assert.equal(res.json.results.vulnerabilities.totalPackages, 2);
    assert.equal(res.json.results.vulnerabilities.scannedPackages, 2);
  });
});
