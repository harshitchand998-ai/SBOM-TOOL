import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startServer } from '../server.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

describe('Project management CRUD and strict per-user ownership isolation', () => {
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

  it('requires authentication for all project endpoints', async () => {
    const anon = createHttpTestClient(baseUrl);
    const fakeId = crypto.randomUUID();

    assert.equal((await anon.request('GET', '/api/projects')).status, 401);
    assert.equal((await anon.request('POST', '/api/projects', { json: { name: 'X' } })).status, 401);
    assert.equal((await anon.request('GET', `/api/projects/${fakeId}`)).status, 401);
    assert.equal((await anon.request('PATCH', `/api/projects/${fakeId}`, { json: { name: 'Y' } })).status, 401);
    assert.equal((await anon.request('DELETE', `/api/projects/${fakeId}`)).status, 401);
  });

  it('creates, lists, retrieves, updates, and deletes projects for authenticated owner', async () => {
    const user = createHttpTestClient(baseUrl);
    await user.registerAndLogin({
      name: 'Project Owner',
      email: 'owner@example.com',
      password: 'Password123!',
    });

    const createRes = await user.request('POST', '/api/projects', {
      json: { name: '  Payment Gateway  ', description: '  Core billing service  ' },
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.json.success, true);
    const project = createRes.json.project;
    assert.ok(project.id);
    assert.equal(project.name, 'Payment Gateway');
    assert.equal(project.description, 'Core billing service');
    assert.equal(project.totalScans, 0);
    assert.equal(project.latestScanStatus, null);

    const createSecond = await user.request('POST', '/api/projects', {
      json: { name: 'Auth Microservice' },
    });
    assert.equal(createSecond.status, 201);

    const listRes = await user.request('GET', '/api/projects');
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.projects.length, 2);
    assert.equal(listRes.json.projects[0].name, 'Auth Microservice');
    assert.equal(listRes.json.projects[1].name, 'Payment Gateway');

    const detailRes = await user.request('GET', `/api/projects/${project.id}`);
    assert.equal(detailRes.status, 200);
    assert.equal(detailRes.json.project.id, project.id);
    assert.equal(detailRes.json.project.latestScan, null);

    const patchRes = await user.request('PATCH', `/api/projects/${project.id}`, {
      json: { name: 'Billing Gateway v2', description: 'Updated PostgreSQL project' },
    });
    assert.equal(patchRes.status, 200);
    assert.equal(patchRes.json.project.name, 'Billing Gateway v2');
    assert.equal(patchRes.json.project.description, 'Updated PostgreSQL project');

    const delRes = await user.request('DELETE', `/api/projects/${project.id}`);
    assert.equal(delRes.status, 200);
    assert.equal(delRes.json.success, true);

    const afterDelGet = await user.request('GET', `/api/projects/${project.id}`);
    assert.equal(afterDelGet.status, 404);
    assert.equal(afterDelGet.json.code, 'PROJECT_NOT_FOUND');
  });

  it('validates project fields and UUID format', async () => {
    const user = createHttpTestClient(baseUrl);
    await user.registerAndLogin({
      name: 'Validator User',
      email: 'validate@example.com',
      password: 'Password123!',
    });

    const missingName = await user.request('POST', '/api/projects', { json: { name: '   ' } });
    assert.equal(missingName.status, 400);

    const tooLongName = await user.request('POST', '/api/projects', {
      json: { name: 'a'.repeat(151) },
    });
    assert.equal(tooLongName.status, 400);

    const badDesc = await user.request('POST', '/api/projects', {
      json: { name: 'Valid', description: 12345 },
    });
    assert.equal(badDesc.status, 400);

    const badUuidGet = await user.request('GET', '/api/projects/not-a-valid-uuid');
    assert.equal(badUuidGet.status, 400);

    const created = await user.request('POST', '/api/projects', { json: { name: 'Valid Project' } });
    const emptyPatch = await user.request('PATCH', `/api/projects/${created.json.project.id}`, {
      json: {},
    });
    assert.equal(emptyPatch.status, 400);
  });

  it('prevents cross-user access to projects across all CRUD operations', async () => {
    const userA = createHttpTestClient(baseUrl);
    await userA.registerAndLogin({
      name: 'Alice',
      email: 'alice@example.com',
      password: 'Password123!',
    });

    const userB = createHttpTestClient(baseUrl);
    await userB.registerAndLogin({
      name: 'Bob',
      email: 'bob@example.com',
      password: 'Password123!',
    });

    const created = await userA.request('POST', '/api/projects', {
      json: { name: 'Alice Secret Project', description: 'Private' },
    });
    const aliceProjectId = created.json.project.id;

    const bobList = await userB.request('GET', '/api/projects');
    assert.equal(bobList.status, 200);
    assert.equal(bobList.json.projects.length, 0);

    const bobGet = await userB.request('GET', `/api/projects/${aliceProjectId}`);
    assert.equal(bobGet.status, 404);
    assert.equal(bobGet.json.code, 'PROJECT_NOT_FOUND');

    const bobPatch = await userB.request('PATCH', `/api/projects/${aliceProjectId}`, {
      json: { name: 'Hijacked' },
    });
    assert.equal(bobPatch.status, 404);

    const bobDel = await userB.request('DELETE', `/api/projects/${aliceProjectId}`);
    assert.equal(bobDel.status, 404);

    // Confirm Alice's project remains intact
    const aliceGet = await userA.request('GET', `/api/projects/${aliceProjectId}`);
    assert.equal(aliceGet.status, 200);
    assert.equal(aliceGet.json.project.name, 'Alice Secret Project');
  });
});
