import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startServer } from '../server.js';
import {
  cleanupTempProject,
  materializeTempProject,
  sanitizeUploadRelativePath,
} from '../utils/uploadSecurity.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

const VALID_PKG_JSON = JSON.stringify({
  name: 'sample-app',
  version: '1.0.0',
  dependencies: { 'is-odd': '3.0.1' },
});

const VALID_LOCKFILE = JSON.stringify({
  name: 'sample-app',
  version: '1.0.0',
  lockfileVersion: 3,
  requires: true,
  packages: {
    '': {
      name: 'sample-app',
      version: '1.0.0',
      dependencies: { 'is-odd': '3.0.1' },
    },
    'node_modules/is-odd': {
      version: '3.0.1',
      resolved: 'https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz',
      integrity: 'sha512-CQpnW68y6g=',
    },
  },
});

describe('Secure multipart project upload, scan lifecycle, isolation, and cleanup', () => {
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
      maxUploadSizeMb: 1,
      maxUploadFiles: 10,
      scanTimeoutMs: 5000,
      rateLimitOptions: { enabled: false },
      scanOptions: {
        queryBatch: async (packages) =>
          packages.map((pkg) => ({ package: pkg, vulnerabilities: [] })),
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

  it('requires authentication on all scan routes and rejects invalid UUIDs', async () => {
    const anon = createHttpTestClient(baseUrl);
    const pid = crypto.randomUUID();
    const sid = crypto.randomUUID();

    assert.equal(
      (await anon.uploadFiles(pid, [{ relativePath: 'package.json', data: VALID_PKG_JSON }])).status,
      401
    );
    assert.equal((await anon.request('GET', `/api/projects/${pid}/scans`)).status, 401);
    assert.equal((await anon.request('GET', `/api/scans/${sid}`)).status, 401);
    assert.equal((await anon.request('GET', `/api/scans/${sid}/status`)).status, 401);
    assert.equal((await anon.request('GET', `/api/scans/${sid}/results`)).status, 401);

    const user = createHttpTestClient(baseUrl);
    await user.registerAndLogin({
      name: 'UUID User',
      email: 'uuid@example.com',
      password: 'Password123!',
    });

    assert.equal((await user.request('GET', '/api/scans/not-a-uuid')).status, 400);
    assert.equal((await user.request('GET', '/api/projects/bad-uuid/scans')).status, 400);
  });

  it('rejects missing files, traversal paths, disallowed files, duplicates, and conflicts', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'Security Uploader',
      email: 'secupload@example.com',
      password: 'Password123!',
    });
    const projectRes = await client.request('POST', '/api/projects', {
      json: { name: 'Sec Test Project' },
    });
    const projectId = projectRes.json.project.id;

    // 1. Missing files
    const noFiles = await client.uploadParts(projectId, [{ name: 'note', value: 'empty' }]);
    assert.equal(noFiles.status, 400);
    assert.equal(noFiles.json.code, 'NO_FILES_UPLOADED');

    // 2. Traversal via filename without paths field
    const rawTraversal = await client.uploadParts(projectId, [
      { name: 'files', filename: '../../package.json', data: VALID_PKG_JSON },
    ]);
    assert.equal(rawTraversal.status, 400);
    assert.equal(rawTraversal.json.code, 'INVALID_UPLOAD_PATH');

    // 3. Traversal via paths field, backslash traversal, absolute paths, null byte
    for (const badPath of ['../package.json', '..\\package.json', '/etc/package.json', 'C:\\package.json']) {
      const res = await client.uploadFiles(projectId, [{ relativePath: badPath, data: VALID_PKG_JSON }]);
      assert.equal(res.status, 400, `Expected 400 for path ${badPath}`);
      assert.equal(res.json.code, 'INVALID_UPLOAD_PATH');
    }

    assert.throws(
      () => sanitizeUploadRelativePath('pack\0age.json'),
      (err) => err?.code === 'INVALID_UPLOAD_PATH'
    );

    // 4. Forbidden directories (node_modules / .git)
    const nodeMods = await client.uploadFiles(projectId, [
      { relativePath: 'node_modules/pkg/package.json', data: VALID_PKG_JSON },
    ]);
    assert.equal(nodeMods.status, 400);
    assert.equal(nodeMods.json.code, 'FORBIDDEN_UPLOAD_PATH');

    // 5. Sensitive/disallowed & unsupported files
    for (const badFile of ['.env', '.npmrc', 'id_rsa', 'evil.sh']) {
      const res = await client.uploadFiles(projectId, [{ relativePath: badFile, data: 'SECRET=1' }]);
      assert.equal(res.status, 422, `Expected 422 for sensitive file ${badFile}`);
      assert.equal(res.json.code, 'FORBIDDEN_FILE_TYPE');
    }

    const unsupportedJs = await client.uploadFiles(projectId, [
      { relativePath: 'index.js', data: 'console.log("pwn")' },
    ]);
    assert.equal(unsupportedJs.status, 422);
    assert.equal(unsupportedJs.json.code, 'UNSUPPORTED_FILE_TYPE');

    // 5b. Disallowed MIME type and NUL-byte binary disguised as package.json
    const badMime = await client.uploadParts(projectId, [
      {
        name: 'files',
        filename: 'package.json',
        contentType: 'application/x-sh',
        data: VALID_PKG_JSON,
      },
    ]);
    assert.equal(badMime.status, 422);
    assert.equal(badMime.json.code, 'UNSUPPORTED_MIME_TYPE');

    const binarySpoof = await client.uploadParts(projectId, [
      {
        name: 'files',
        filename: 'package.json',
        contentType: 'application/json',
        data: Buffer.from([0x7b, 0x00, 0x7d]),
      },
    ]);
    assert.equal(binarySpoof.status, 422);
    assert.equal(binarySpoof.json.code, 'INVALID_FILE_CONTENT');

    // 6. Mismatched paths length
    const mismatch = await client.uploadParts(projectId, [
      { name: 'files', filename: 'package.json', data: VALID_PKG_JSON },
      { name: 'files', filename: 'package-lock.json', data: VALID_LOCKFILE },
      { name: 'paths', value: 'package.json' },
    ]);
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.json.code, 'INVALID_UPLOAD_METADATA');

    // 7. Duplicate paths
    const duplicate = await client.uploadFiles(projectId, [
      { relativePath: 'package.json', data: VALID_PKG_JSON },
      { relativePath: './package.json', data: VALID_PKG_JSON },
    ]);
    assert.equal(duplicate.status, 400);
    assert.equal(duplicate.json.code, 'DUPLICATE_UPLOAD_PATH');
  });

  it('enforces upload size limits (single & cumulative) and max file count limits cleanly', async () => {
    const tightServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      maxUploadSizeMb: 1, // 1 MiB
      maxUploadFiles: 3,
      rateLimitOptions: { enabled: false },
    });

    try {
      const tightUrl = `http://127.0.0.1:${tightServer.server.address().port}`;
      const client = createHttpTestClient(tightUrl);
      await client.registerAndLogin({
        name: 'Limit Tester',
        email: 'limits@example.com',
        password: 'Password123!',
      });
      const proj = await client.request('POST', '/api/projects', { json: { name: 'Limits Project' } });
      const projectId = proj.json.project.id;

      // Exceed file count (4 files when limit is 3)
      const tooMany = await client.uploadFiles(projectId, [
        { relativePath: 'package.json', data: VALID_PKG_JSON },
        { relativePath: 'a/package.json', data: VALID_PKG_JSON },
        { relativePath: 'b/package.json', data: VALID_PKG_JSON },
        { relativePath: 'c/package.json', data: VALID_PKG_JSON },
      ]);
      assert.equal(tooMany.status, 413);
      assert.equal(tooMany.json.code, 'TOO_MANY_FILES');

      // Exceed single file size (> 1 MiB)
      const bigSingle = Buffer.alloc(1024 * 1024 + 512, 'a');
      const oversizeSingle = await client.uploadFiles(projectId, [
        { relativePath: 'package.json', data: bigSingle },
      ]);
      assert.equal(oversizeSingle.status, 413);
      assert.equal(oversizeSingle.json.code, 'UPLOAD_TOO_LARGE');

      // Exceed cumulative size (2 x 600 KiB = 1200 KiB > 1024 KiB)
      const chunkA = Buffer.alloc(600 * 1024, ' ');
      const chunkB = Buffer.alloc(600 * 1024, ' ');
      const oversizeCumulative = await client.uploadFiles(projectId, [
        { relativePath: 'package.json', data: chunkA },
        { relativePath: 'package-lock.json', data: chunkB },
      ]);
      assert.equal(oversizeCumulative.status, 413);
      assert.equal(oversizeCumulative.json.code, 'UPLOAD_TOO_LARGE');
    } finally {
      await tightServer.close();
    }
  });

  it('rejects concurrent scans (409), blocks unfinished /results (409), creates 0o700 temp dirs, and cleans them up', async () => {
    let releaseScanGate;
    let startedTempDir = null;
    const gate = new Promise((resolve) => {
      releaseScanGate = resolve;
    });
    let dirExistsDuringRun = false;
    let dirModeDuringRun = null;

    const customServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { enabled: false },
      scanExecutor: async (tempDir) => {
        startedTempDir = tempDir;
        dirExistsDuringRun = fs.existsSync(tempDir);
        dirModeDuringRun = fs.statSync(tempDir).mode & 0o777;
        await gate;
        throw new Error(`Simulated failure inside ${tempDir}/package.json`);
      },
    });

    try {
      const url = `http://127.0.0.1:${customServer.server.address().port}`;
      const client = createHttpTestClient(url);
      await client.registerAndLogin({
        name: 'Lifecycle Tester',
        email: 'lifecycle@example.com',
        password: 'Password123!',
      });
      const proj = await client.request('POST', '/api/projects', {
        json: { name: 'Lifecycle Project' },
      });
      const projectId = proj.json.project.id;

      const scan1Res = await client.uploadFiles(projectId, [
        { relativePath: 'package.json', data: VALID_PKG_JSON },
        { relativePath: 'package-lock.json', data: VALID_LOCKFILE },
      ]);
      assert.equal(scan1Res.status, 202);
      const scanId = scan1Res.json.scan.id;

      // Results requested before completion must return 409
      const prematureResults = await client.request('GET', `/api/scans/${scanId}/results`);
      assert.equal(prematureResults.status, 409);
      assert.equal(prematureResults.json.code, 'SCAN_NOT_COMPLETED');

      // Second concurrent upload for same project must return 409
      const secondUpload = await client.uploadFiles(projectId, [
        { relativePath: 'package.json', data: VALID_PKG_JSON },
      ]);
      assert.equal(secondUpload.status, 409);
      assert.equal(secondUpload.json.code, 'SCAN_ALREADY_IN_PROGRESS');

      // Wait briefly until executor captured tempDir, then release gate
      for (let i = 0; i < 40 && !startedTempDir; i++) {
        await new Promise((r) => setTimeout(r, 20));
      }
      assert.ok(startedTempDir, 'Expected scanExecutor to receive tempDir');
      assert.equal(dirExistsDuringRun, true);
      assert.equal(dirModeDuringRun, 0o700);

      releaseScanGate();
      const finalScan = await client.waitForScan(scanId);
      assert.equal(finalScan.status, 'failed');
      // Temp path must be redacted in persisted error message
      assert.equal(finalScan.errorMessage.includes(startedTempDir), false);
      assert.match(finalScan.errorMessage, /\/project\/package\.json/);

      // Temp dir MUST be cleaned up in finally block even after failure
      assert.equal(fs.existsSync(startedTempDir), false);

      // Direct materialize + cleanup utility check
      const directTemp = materializeTempProject([
        { relativePath: 'nested/package.json', buffer: Buffer.from(VALID_PKG_JSON) },
      ]);
      assert.equal(fs.existsSync(directTemp), true);
      cleanupTempProject(directTemp);
      assert.equal(fs.existsSync(directTemp), false);
    } finally {
      releaseScanGate?.();
      await customServer.close();
    }
  });

  it('enforces cross-user scan isolation and supports paginated scan history', async () => {
    const userA = createHttpTestClient(baseUrl);
    await userA.registerAndLogin({
      name: 'User A',
      email: 'scana@example.com',
      password: 'Password123!',
    });

    const userB = createHttpTestClient(baseUrl);
    await userB.registerAndLogin({
      name: 'User B',
      email: 'scanb@example.com',
      password: 'Password123!',
    });

    const projA = await userA.request('POST', '/api/projects', { json: { name: 'Project A' } });
    const projectId = projA.json.project.id;

    // Create 3 sequential scans
    const scanIds = [];
    for (let i = 0; i < 3; i++) {
      const upload = await userA.uploadFiles(projectId, [
        { relativePath: 'package.json', data: VALID_PKG_JSON },
        { relativePath: 'package-lock.json', data: VALID_LOCKFILE },
      ]);
      assert.equal(upload.status, 202);
      const id = upload.json.scan.id;
      scanIds.push(id);
      const done = await userA.waitForScan(id);
      assert.equal(done.status, 'completed');
    }

    // Pagination check (newest first)
    const page1 = await userA.request('GET', `/api/projects/${projectId}/scans?limit=2&offset=0`);
    assert.equal(page1.status, 200);
    assert.equal(page1.json.scans.length, 2);
    assert.equal(page1.json.pagination.total, 3);
    assert.equal(page1.json.scans[0].id, scanIds[2]);
    assert.equal(page1.json.scans[1].id, scanIds[1]);

    const page2 = await userA.request('GET', `/api/projects/${projectId}/scans?limit=2&offset=2`);
    assert.equal(page2.status, 200);
    assert.equal(page2.json.scans.length, 1);
    assert.equal(page2.json.scans[0].id, scanIds[0]);

    // Cross-user rejection on upload, list, get, status, results
    assert.equal(
      (await userB.uploadFiles(projectId, [{ relativePath: 'package.json', data: VALID_PKG_JSON }]))
        .status,
      404
    );
    assert.equal((await userB.request('GET', `/api/projects/${projectId}/scans`)).status, 404);
    assert.equal((await userB.request('GET', `/api/scans/${scanIds[0]}`)).status, 404);
    assert.equal((await userB.request('GET', `/api/scans/${scanIds[0]}/status`)).status, 404);
    assert.equal((await userB.request('GET', `/api/scans/${scanIds[0]}/results`)).status, 404);
  });
});
