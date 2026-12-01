import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { chromium } from 'playwright-core';
import { startServer } from '../../server.js';
import { createGoogleOAuthClient } from '../../utils/googleOAuth.js';
import {
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from '../helpers/pgTestHarness.js';

function resolveChromeExecutable() {
  const candidates = [
    process.env.CHROME_EXECUTABLE_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error('No Chromium/Google Chrome executable found for Playwright E2E tests.');
}

function writeTempProject(baseDir, folderName, files) {
  const dir = path.join(baseDir, folderName);
  fs.mkdirSync(dir, { recursive: true });
  const paths = [];
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
    paths.push(full);
  }
  return paths;
}

function makeLockV3(name, version, deps) {
  const packages = {
    '': { name, version, dependencies: deps },
  };
  for (const [depName, depVer] of Object.entries(deps)) {
    packages[`node_modules/${depName}`] = {
      version: depVer,
      resolved: `https://registry.npmjs.org/${depName}/-/${depName}-${depVer}.tgz`,
      integrity: `sha512-${Buffer.from(`${depName}@${depVer}`).toString('base64')}`,
    };
  }
  return {
    'package.json': JSON.stringify({ name, version, dependencies: deps }),
    'package-lock.json': JSON.stringify({
      name,
      version,
      lockfileVersion: 3,
      requires: true,
      packages,
    }),
  };
}

function createE2EMockGoogleServer(clientId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'e2e-google-kid';
  jwk.alg = 'RS256';
  jwk.use = 'sig';

  let nextIdentity = {
    sub: 'google-e2e-sub-default',
    email: 'googlee2e@example.com',
    name: 'Google E2E User',
    cancel: false,
  };
  const codeToProfile = new Map();

  function signIdToken({ nonce, sub, email, name }) {
    const now = Math.floor(Date.now() / 1000);
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: jwk.kid })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify({
      iss: 'https://accounts.google.com',
      aud: clientId,
      azp: clientId,
      sub,
      email,
      email_verified: true,
      name,
      picture: 'https://lh3.googleusercontent.com/a/e2e-avatar',
      iat: now - 5,
      exp: now + 300,
      nonce,
    })).toString('base64url');
    const sig = crypto.sign('RSA-SHA256', Buffer.from(`${headerB64}.${payloadB64}`), privateKey).toString('base64url');
    return `${headerB64}.${payloadB64}.${sig}`;
  }

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && reqUrl.pathname === '/authorize') {
      const redirectUri = reqUrl.searchParams.get('redirect_uri');
      const state = reqUrl.searchParams.get('state');
      const nonce = reqUrl.searchParams.get('nonce');
      const target = new URL(redirectUri);
      if (nextIdentity.cancel) {
        target.searchParams.set('error', 'access_denied');
        target.searchParams.set('state', state);
      } else {
        const authCode = `e2e-code-${crypto.randomBytes(8).toString('hex')}`;
        codeToProfile.set(authCode, { ...nextIdentity, nonce });
        target.searchParams.set('code', authCode);
        target.searchParams.set('state', state);
      }
      res.writeHead(302, { Location: target.toString() });
      res.end();
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/token') {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const profile = codeToProfile.get(params.get('code'));
        if (!profile) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          access_token: 'e2e-access-token',
          token_type: 'Bearer',
          expires_in: 3600,
          id_token: signIdToken(profile),
        }));
      });
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/certs') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ keys: [jwk] }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  return {
    server,
    setNextIdentity(identity) {
      nextIdentity = { cancel: false, ...identity };
    },
  };
}

describe('Playwright Browser End-to-End Tests (Auth, OAuth, Passwords, Projects, Upload Modal, SBOM Scan, Comparison & Downloads)', () => {
  const E2E_GOOGLE_CLIENT_ID = 'e2e-google-client.apps.googleusercontent.com';
  const E2E_GOOGLE_CLIENT_SECRET = 'e2e-google-client-secret';

  let pgCluster;
  let mockGoogle;
  let serverCtx;
  let baseUrl;
  let browser;
  let tmpUploadRoot;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
    mockGoogle = createE2EMockGoogleServer(E2E_GOOGLE_CLIENT_ID);
    await new Promise((resolve) => mockGoogle.server.listen(0, '127.0.0.1', resolve));
    const googlePort = mockGoogle.server.address().port;

    let dynamicCallbackUrl = '';
    const googleOAuthClient = {
      isEnabled: () => true,
      buildAuthorizationUrl: (args) =>
        createGoogleOAuthClient({
          clientId: E2E_GOOGLE_CLIENT_ID,
          clientSecret: E2E_GOOGLE_CLIENT_SECRET,
          callbackUrl: dynamicCallbackUrl,
          authEndpoint: `http://127.0.0.1:${googlePort}/authorize`,
          tokenEndpoint: `http://127.0.0.1:${googlePort}/token`,
          jwksEndpoint: `http://127.0.0.1:${googlePort}/certs`,
        }).buildAuthorizationUrl(args),
      exchangeAuthorizationCode: (args) =>
        createGoogleOAuthClient({
          clientId: E2E_GOOGLE_CLIENT_ID,
          clientSecret: E2E_GOOGLE_CLIENT_SECRET,
          callbackUrl: dynamicCallbackUrl,
          authEndpoint: `http://127.0.0.1:${googlePort}/authorize`,
          tokenEndpoint: `http://127.0.0.1:${googlePort}/token`,
          jwksEndpoint: `http://127.0.0.1:${googlePort}/certs`,
        }).exchangeAuthorizationCode(args),
      verifyIdToken: (idToken, opts) =>
        createGoogleOAuthClient({
          clientId: E2E_GOOGLE_CLIENT_ID,
          clientSecret: E2E_GOOGLE_CLIENT_SECRET,
          callbackUrl: dynamicCallbackUrl,
          authEndpoint: `http://127.0.0.1:${googlePort}/authorize`,
          tokenEndpoint: `http://127.0.0.1:${googlePort}/token`,
          jwksEndpoint: `http://127.0.0.1:${googlePort}/certs`,
        }).verifyIdToken(idToken, opts),
    };

    serverCtx = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      googleClientId: E2E_GOOGLE_CLIENT_ID,
      googleClientSecret: E2E_GOOGLE_CLIENT_SECRET,
      googleCallbackUrl: 'http://127.0.0.1/api/auth/google/callback',
      googleOAuthClient,
      maxUploadSizeMb: 1,
      rateLimitOptions: { enabled: false },
      scanOptions: {
        queryBatch: async (packages) =>
          packages.map((pkg) => {
            if (pkg.name === 'fail-partial') {
              return {
                package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem || 'npm' },
                error: 'Simulated upstream OSV failure for fail-partial',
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
                    details: 'Upgrade lodash to >= 4.17.21.',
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
    dynamicCallbackUrl = `${baseUrl}/api/auth/google/callback`;
    tmpUploadRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-e2e-files-'));
    browser = await chromium.launch({
      executablePath: resolveChromeExecutable(),
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
  });

  after(async () => {
    if (browser) await browser.close();
    if (serverCtx) await serverCtx.close();
    if (mockGoogle) await new Promise((resolve) => mockGoogle.server.close(resolve));
    if (pgCluster) await pgCluster.cleanup();
    if (tmpUploadRoot) fs.rmSync(tmpUploadRoot, { recursive: true, force: true });
  });

  it('completes full user journey: auth -> password toggles -> upload modal & drag-drop -> projects -> scans -> change password -> compare -> downloads -> logout', async () => {
    await resetDatabaseTables(serverCtx.pool);
    const context = await browser.newContext({ acceptDownloads: true });
    await context.route(/^https:\/\/fonts\.(googleapis|gstatic)\.com\/.*/i, (route) => route.abort());
    const page = await context.newPage();

    const v1Files = writeTempProject(
      tmpUploadRoot,
      'app-v1',
      makeLockV3('demo-webapp', '1.0.0', { lodash: '4.17.20', 'is-odd': '3.0.1', 'mime-types': '2.1.35' })
    );
    const v2Files = writeTempProject(
      tmpUploadRoot,
      'app-v2',
      makeLockV3('demo-webapp', '1.1.0', { lodash: '4.17.21', ms: '2.1.3', 'mime-types': '2.1.35' })
    );
    const partialOsvFiles = writeTempProject(
      tmpUploadRoot,
      'app-partial',
      makeLockV3('demo-partial', '1.0.0', { lodash: '4.17.20', 'fail-partial': '1.0.0' })
    );
    const missingManifestFiles = writeTempProject(tmpUploadRoot, 'missing-manifest', {
      'package-lock.json': JSON.stringify({ name: 'only-lock', lockfileVersion: 3, packages: {} }),
    });
    const malformedLockFiles = writeTempProject(tmpUploadRoot, 'malformed-lock', {
      'package.json': JSON.stringify({ name: 'bad-lock', version: '1.0.0' }),
      'package-lock.json': '{ malformed json',
    });
    const unsupportedYarnFiles = writeTempProject(tmpUploadRoot, 'unsupported-yarn', {
      'package.json': JSON.stringify({ name: 'yarn-app', version: '1.0.0' }),
      'yarn.lock': '# yarn lockfile v1\n',
    });
    const invalidEnvFiles = writeTempProject(tmpUploadRoot, 'invalid-env', {
      '.env': 'SECRET_TOKEN=supersecret\n',
    });

    const uploadViaModal = async (filePaths) => {
      await page.click('#openUploadModalBtn');
      await page.waitForSelector('#uploadModal.open');
      await page.setInputFiles('#filesInput', filePaths);
      await page.waitForFunction(() => document.querySelectorAll('#uploadFileList .upload-file-row').length > 0);
      await page.click('#startUploadBtn');
      await page.waitForSelector('#uploadProgressBox.active.success', { timeout: 10000 });
      await page.click('#cancelUploadModalBtn');
      await page.waitForFunction(() => document.getElementById('uploadModal')?.hidden === true);
    };

    try {
      // 1. Verify Google button, password visibility toggle without clearing value, and register
      await page.goto(`${baseUrl}/login.html?mode=signup`, { waitUntil: 'domcontentloaded' });
      const googleBtnText = await page.textContent('#googleAuthBtn');
      assert.match(googleBtnText, /Continue with Google/);

      await page.fill('#signupName', 'E2E Security Lead');
      await page.fill('#signupEmail', 'e2e@example.com');
      await page.fill('#signupPass', 'E2EStrongPass123!');
      assert.equal(await page.getAttribute('#signupPass', 'type'), 'password');
      const signupToggle = '[data-password-toggle][aria-controls="signupPass"]';
      assert.equal(await page.getAttribute(signupToggle, 'aria-label'), 'Show password');
      await page.click(signupToggle);
      assert.equal(await page.getAttribute('#signupPass', 'type'), 'text');
      assert.equal(await page.getAttribute(signupToggle, 'aria-label'), 'Hide password');
      assert.equal(await page.inputValue('#signupPass'), 'E2EStrongPass123!');
      await page.click(signupToggle);
      assert.equal(await page.getAttribute('#signupPass', 'type'), 'password');
      assert.equal(await page.inputValue('#signupPass'), 'E2EStrongPass123!');

      await page.fill('#signupConfirm', 'E2EStrongPass123!');
      await page.click('#signUpSubmitBtn');

      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.waitForFunction(() =>
        (document.getElementById('dashUserLabel')?.textContent || '').includes('e2e@example.com')
      );

      // 2. Refresh page -> verify session persists via HTTP-only cookie
      await page.reload({ waitUntil: 'networkidle' });
      const userLabel = await page.textContent('#dashUserLabel');
      assert.match(userLabel, /E2E Security Lead/);

      // 3. Custom Project Dropdown, long names, keyboard nav, Delete Modal guards & API error handling
      await page.fill('#newProjectName', 'E2E Primary Service');
      await page.fill('#newProjectDesc', 'Automated E2E verification project');
      await page.click('#createProjectSubmitBtn');
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '1');

      await page.click('#toggleNewProjectBtn');
      await page.fill('#newProjectName', 'very-long-enterprise-microservice-gateway-repository-name-with-wrapping');
      await page.click('#createProjectSubmitBtn');
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '2');

      await page.click('#toggleNewProjectBtn');
      await page.fill('#newProjectName', 'E2E Temporary Service');
      await page.click('#createProjectSubmitBtn');
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '3');

      // Custom accessible listbox opens (not native <select>), supports ArrowDown/Enter/Escape/outside-click
      assert.equal(await page.evaluate(() => document.getElementById('projectSelect')?.tagName), 'BUTTON');
      await page.focus('#projectSelect');
      await page.keyboard.press('Enter');
      await page.waitForSelector('#projectListbox:not([hidden])');
      await page.keyboard.press('ArrowDown');
      await page.keyboard.press('Enter');
      await page.waitForSelector('#projectListbox[hidden]', { state: 'attached' });

      // Outside click closes dropdown cleanly
      await page.click('#projectSelect');
      await page.waitForSelector('#projectListbox:not([hidden])');
      await page.click('#resTitle');
      await page.waitForSelector('#projectListbox[hidden]', { state: 'attached' });

      // Delete modal: Escape, Enter safety (must NOT delete), Cancel, failed DELETE error, then real DELETE
      const selectProjectByName = async (name) => {
        await page.click('#projectSelect');
        await page.click(`#projectListbox [role="option"]:has-text("${name}")`);
      };
      await selectProjectByName('E2E Temporary Service');

      await page.click('#deleteProjectBtn');
      await page.waitForSelector('#deleteProjectModal.open');
      assert.equal(await page.evaluate(() => document.activeElement?.id), 'cancelDeleteModalBtn');
      await page.keyboard.press('Escape');
      await page.waitForFunction(() => document.getElementById('deleteProjectModal')?.hidden === true);
      assert.equal(await page.evaluate(() => document.activeElement?.id), 'deleteProjectBtn');
      assert.equal(await page.textContent('#projectCount'), '3');

      // Pressing Enter right after open cancels safely instead of deleting
      await page.click('#deleteProjectBtn');
      await page.waitForSelector('#deleteProjectModal.open');
      await page.keyboard.press('Enter');
      await page.waitForFunction(() => document.getElementById('deleteProjectModal')?.hidden === true);
      assert.equal(await page.textContent('#projectCount'), '3');

      // Simulated DELETE API failure displays inline error without closing modal
      await page.click('#deleteProjectBtn');
      await page.waitForSelector('#deleteProjectModal.open');
      let failOnce = true;
      await page.route('**/api/projects/*', (route) => {
        if (failOnce && route.request().method() === 'DELETE') {
          failOnce = false;
          return route.fulfill({
            status: 500,
            contentType: 'application/json',
            body: JSON.stringify({ success: false, error: 'Simulated server delete failure' }),
          });
        }
        return route.continue();
      });
      await page.click('#confirmDeleteProjectBtn');
      await page.waitForSelector('#deleteModalError.show');
      assert.match(await page.textContent('#deleteModalError'), /Simulated server delete failure/);
      assert.equal(await page.textContent('#projectCount'), '3');

      // Confirm actual deletion removes temporary & long-name projects cleanly
      await page.click('#confirmDeleteProjectBtn');
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '2');

      await selectProjectByName('very-long-enterprise-microservice-gateway-repository-name-with-wrapping');
      await page.click('#deleteProjectBtn');
      await page.waitForSelector('#deleteProjectModal.open');
      await page.click('#confirmDeleteProjectBtn');
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '1');

      // 4. Cross-user browser isolation check in separate context
      const otherCtx = await browser.newContext();
      await otherCtx.route(/^https:\/\/fonts\.(googleapis|gstatic)\.com\/.*/i, (route) => route.abort());
      try {
        const otherPage = await otherCtx.newPage();
        await otherPage.goto(`${baseUrl}/login.html?mode=signup`, { waitUntil: 'domcontentloaded' });
        await otherPage.fill('#signupName', 'Isolated Second User');
        await otherPage.fill('#signupEmail', 'e2e2@example.com');
        await otherPage.fill('#signupPass', 'SecondStrongPass123!');
        await otherPage.fill('#signupConfirm', 'SecondStrongPass123!');
        await otherPage.click('#signUpSubmitBtn');
        await otherPage.waitForURL('**/dashboard.html**', { timeout: 10000 });
        await otherPage.waitForTimeout(300);
        const otherProjCount = await otherPage.textContent('#projectCount');
        assert.equal(otherProjCount, '0');
      } finally {
        await otherCtx.close();
      }

      // 5. Custom Upload Modal: invalid file rejection + removal -> filechooser via Browse Files -> progress -> poll
      await page.click('#openUploadModalBtn');
      await page.waitForSelector('#uploadModal.open');
      assert.match(await page.textContent('#uploadModalTitle'), /Upload Project Files/);
      assert.match(await page.textContent('#modalDropzone'), /Drag and drop your files here/);

      // Selecting sensitive .env displays REJECTED badge, inline warning, and disables upload until removed
      await page.setInputFiles('#filesInput', invalidEnvFiles);
      await page.waitForSelector('#uploadFileList .upload-file-row.invalid');
      assert.match(await page.textContent('#uploadModalError'), /\.env/);
      assert.equal(await page.isDisabled('#startUploadBtn'), true);
      await page.click('#uploadFileList [data-remove-file-idx="0"]');
      await page.waitForFunction(() => document.querySelectorAll('#uploadFileList .upload-file-row').length === 0);
      assert.equal(await page.textContent('#uploadModalError'), '');

      const [chooser1] = await Promise.all([
        page.waitForEvent('filechooser'),
        page.click('#pickFilesBtn'),
      ]);
      await chooser1.setFiles(v1Files);
      await page.waitForFunction(() => document.querySelectorAll('#uploadFileList .upload-file-row').length === 2);
      assert.equal(await page.isDisabled('#startUploadBtn'), false);
      await page.click('#startUploadBtn');
      await page.waitForSelector('#uploadProgressBox.active.success', { timeout: 10000 });
      assert.match(await page.textContent('#uploadProgressPct'), /100%/);
      await page.click('#cancelUploadModalBtn');
      await page.waitForFunction(() => document.getElementById('uploadModal')?.hidden === true);

      await page.waitForFunction(
        () => document.querySelectorAll('#historyList .history-item').length === 1 &&
          document.getElementById('downloadBomBtn')?.disabled === false,
        { timeout: 15000 }
      );

      assert.equal(await page.textContent('#tabVulnCount'), '1');
      await page.click('#resultTabs [data-tab="vulnerabilities"]');
      assert.match(await page.textContent('#resultStage'), /GHSA-35jh-r3h4-6jhm/);
      await page.click('#resultTabs [data-tab="components"]');
      assert.match(await page.textContent('#resultStage'), /lodash/);
      await page.click('#resultTabs [data-tab="anomalies"]');
      await page.click('#resultTabs [data-tab="json"]');
      assert.match(await page.textContent('#resultStage'), /"specVersion": "1\.7"/);

      // Refresh page and confirm PostgreSQL scan history persists
      await page.reload({ waitUntil: 'networkidle' });
      await page.waitForFunction(() => document.getElementById('historyCount')?.textContent === '1');

      // 6. Upload Scan #2 (v2) via Drag and Drop inside Upload Modal
      const v2Payloads = v2Files.map((fp) => ({
        name: path.basename(fp),
        content: fs.readFileSync(fp, 'utf8'),
      }));
      await page.click('#openUploadModalBtn');
      await page.waitForSelector('#uploadModal.open');
      await page.evaluate((filesData) => {
        const dt = new DataTransfer();
        for (const item of filesData) {
          dt.items.add(new File([item.content], item.name, { type: 'application/json' }));
        }
        const dz = document.getElementById('modalDropzone');
        dz.dispatchEvent(new DragEvent('dragover', { bubbles: true, cancelable: true, dataTransfer: dt }));
        dz.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
      }, v2Payloads);
      await page.waitForFunction(() => document.querySelectorAll('#uploadFileList .upload-file-row').length === 2);
      await page.click('#startUploadBtn');
      await page.waitForSelector('#uploadProgressBox.active.success', { timeout: 10000 });
      await page.click('#closeUploadModalBtn');
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '2' &&
          document.getElementById('downloadBomBtn')?.disabled === false &&
          (document.getElementById('resTitle')?.textContent || '').includes('1.1.0'),
        { timeout: 15000 }
      );

      // Capture exact IDs of completed scans before triggering error scans
      const completedScans = await page.evaluate(async () => {
        const pRes = await fetch('/api/projects');
        const pJson = await pRes.json();
        const sRes = await fetch(`/api/projects/${pJson.projects[0].id}/scans?limit=10`);
        const sJson = await sRes.json();
        return sJson.scans.filter((s) => s.status === 'completed');
      });
      assert.equal(completedScans.length, 2);
      const scan2Id = completedScans[0].id;
      const scan1Id = completedScans[1].id;

      // 7. Compare Scan 1 -> Scan 2 inside Dashboard Compare tab using custom dropdowns
      const pickCustomOption = async (triggerSel, menuSel, val) => {
        await page.click(triggerSel);
        await page.click(`${menuSel} [data-value="${val}"]`);
      };

      await page.click('#resultTabs [data-tab="compare"]');
      await pickCustomOption('#compareSourceSelect', '#compareSourceListbox', scan1Id);
      await pickCustomOption('#compareTargetSelect', '#compareTargetListbox', scan2Id);
      await page.click('#runCompareBtn');
      await page.waitForSelector('#compareSummaryGrid', { timeout: 10000 });

      assert.equal((await page.textContent('#cmpAddedCount')).trim(), '1');
      assert.equal((await page.textContent('#cmpRemovedCount')).trim(), '1');
      assert.equal((await page.textContent('#cmpChangedCount')).trim(), '1');
      assert.equal((await page.textContent('#cmpUnchangedCount')).trim(), '1');
      const cmpStageText = await page.textContent('#resultStage');
      assert.match(cmpStageText, /lodash/);
      assert.match(cmpStageText, /4\.17\.20 → 4\.17\.21/);
      assert.match(cmpStageText, /UPGRADE/);

      // Self-compare guard notice in UI
      await pickCustomOption('#compareTargetSelect', '#compareTargetListbox', scan1Id);
      await page.click('#runCompareBtn');
      await page.waitForSelector('#compareErrorBanner');
      assert.match(await page.textContent('#compareErrorBanner'), /Cannot compare a scan against itself/i);

      // Identical-inventory comparison shows zero-diff empty state
      await uploadViaModal(v1Files);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '3' &&
          document.getElementById('downloadBomBtn')?.disabled === false,
        null,
        { timeout: 15000 }
      );
      const scan3Id = await page.evaluate(async () => {
        const pRes = await fetch('/api/projects');
        const pJson = await pRes.json();
        const sRes = await fetch(`/api/projects/${pJson.projects[0].id}/scans?limit=10`);
        const sJson = await sRes.json();
        return sJson.scans[0].id;
      });
      await page.click('#resultTabs [data-tab="compare"]');
      await pickCustomOption('#compareSourceSelect', '#compareSourceListbox', scan1Id);
      await pickCustomOption('#compareTargetSelect', '#compareTargetListbox', scan3Id);
      await page.click('#runCompareBtn');
      await page.waitForSelector('#compareEmptyDiff', { timeout: 10000 });
      assert.match(await page.textContent('#compareEmptyDiff'), /No Dependency Differences Detected/i);

      await pickCustomOption('#compareTargetSelect', '#compareTargetListbox', scan2Id);

      // 8. Select Scan 1 and verify ALL 4 real downloads via Chrome download events
      await page.click(`#historyList [data-scan-id="${scan1Id}"]`);
      await page.waitForFunction(() => document.getElementById('downloadVulnsBtn')?.disabled === false);

      const expectedArtifacts = [
        ['#downloadBomBtn', (d) => d.bomFormat === 'CycloneDX' && d.specVersion === '1.7'],
        ['#downloadVulnsBtn', (d) => d.status === 'completed' && d.findings.length === 1],
        ['#downloadAnomsBtn', (d) => Array.isArray(d.findings)],
        ['#downloadReportBtn', (d) => Boolean(d.sbom && d.validation?.valid)],
      ];

      for (const [selector, validator] of expectedArtifacts) {
        const [download] = await Promise.all([
          page.waitForEvent('download'),
          page.click(selector),
        ]);
        const filePath = await download.path();
        assert.ok(filePath, `Expected downloaded file for ${selector}`);
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        assert.equal(validator(parsed), true, `Downloaded JSON failed validation for ${selector}`);
      }

      // 9. Error scenarios in browser: missing manifest, malformed lockfile, unsupported yarn.lock, partial OSV, pagination, oversized upload
      const triggerBadFilesAndExpectFailed = async (fileList, expectedHistoryCount) => {
        await uploadViaModal(fileList);
        await page.waitForFunction(
          (count) => document.getElementById('historyCount')?.textContent === String(count) &&
            document.querySelectorAll('#historyList .pill-crit').length >= 1 &&
            document.getElementById('resultStage')?.textContent.includes('SCAN FAILED'),
          expectedHistoryCount,
          { timeout: 15000 }
        );
      };

      await triggerBadFilesAndExpectFailed(missingManifestFiles, 4);
      await triggerBadFilesAndExpectFailed(malformedLockFiles, 5);
      await triggerBadFilesAndExpectFailed(unsupportedYarnFiles, 6);

      // Partial OSV scan in UI preserves CycloneDX 1.7 SBOM & displays INCOMPLETE OSV indicator
      await uploadViaModal(partialOsvFiles);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '7' &&
          (document.getElementById('historyList')?.textContent || '').includes('INCOMPLETE OSV'),
        null,
        { timeout: 15000 }
      );
      await page.click('#resultTabs [data-tab="vulnerabilities"]');
      assert.match(await page.textContent('#resultStage'), /Incomplete Vulnerability Verification/i);

      // Trigger two quick scans to exceed historyLimit (8) and exercise UI pagination
      await uploadViaModal(v2Files);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '8' &&
          document.getElementById('downloadBomBtn')?.disabled === false,
        null,
        { timeout: 15000 }
      );
      await uploadViaModal(v2Files);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '9' &&
          document.getElementById('downloadBomBtn')?.disabled === false &&
          (document.getElementById('historyPageInfo')?.textContent || '').includes('Page 1/2'),
        null,
        { timeout: 15000 }
      );
      await page.click('#historyNextBtn');
      await page.waitForFunction(
        () => (document.getElementById('historyPageInfo')?.textContent || '').includes('Page 2/2') &&
          document.querySelectorAll('#historyList .history-item').length === 1
      );
      await page.click('#historyPrevBtn');
      await page.waitForFunction(
        () => (document.getElementById('historyPageInfo')?.textContent || '').includes('Page 1/2') &&
          document.querySelectorAll('#historyList .history-item').length === 8
      );

      // Disallowed & oversized upload checks via authenticated browser context fetch
      const secChecks = await page.evaluate(async (pid) => {
        const fdSensitive = new FormData();
        fdSensitive.append('files', new Blob(['SECRET=123']), '.env');
        const resEnv = await fetch(`/api/projects/${pid}/scans`, { method: 'POST', body: fdSensitive });

        const fdBig = new FormData();
        fdBig.append('files', new Blob([new Uint8Array(1024 * 1024 + 128)]), 'package.json');
        const resBig = await fetch(`/api/projects/${pid}/scans`, { method: 'POST', body: fdBig });

        return { envStatus: resEnv.status, bigStatus: resBig.status };
      }, (await page.evaluate(async () => (await (await fetch('/api/projects')).json()).projects[0].id)));
      assert.equal(secChecks.envStatus, 422);
      assert.equal(secChecks.bigStatus, 413);

      // 9b. Test all 4 sky themes & responsive viewports (1440, 1280, 768, 390) with zero overflow
      for (const sky of ['morning', 'day', 'night', 'sunset']) {
        await page.click(`.sky-btn[data-sky="${sky}"]`);
        assert.equal(await page.evaluate(() => document.documentElement.dataset.sky), sky);
      }

      for (const vp of [
        { width: 1440, height: 900 },
        { width: 1280, height: 800 },
        { width: 768, height: 1024 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(vp);
        const overflow = await page.evaluate(() => ({
          scrollW: document.documentElement.scrollWidth,
          innerW: window.innerWidth,
        }));
        assert.ok(overflow.scrollW <= overflow.innerW, `Horizontal overflow at ${vp.width}px: ${overflow.scrollW} > ${overflow.innerW}`);
      }

      // Open dropdown & modals at 390px mobile to verify viewport fit
      await page.click('#projectSelect');
      const ddBox = await page.locator('#projectListbox').boundingBox();
      assert.ok(ddBox && ddBox.x >= 0 && ddBox.x + ddBox.width <= 390);
      await page.keyboard.press('Escape');

      await page.click('#deleteProjectBtn');
      const modalBox = await page.locator('#deleteProjectModal .modal-card').boundingBox();
      assert.ok(modalBox && modalBox.x >= 0 && modalBox.x + modalBox.width <= 390 && modalBox.height <= 844);
      await page.click('#cancelDeleteModalBtn');

      await page.click('#openUploadModalBtn');
      const upBox = await page.locator('#uploadModal .modal-card').boundingBox();
      assert.ok(upBox && upBox.x >= 0 && upBox.x + upBox.width <= 390 && upBox.height <= 844);
      await page.click('#cancelUploadModalBtn');

      await page.click('#accountSettingsBtn');
      const accBox = await page.locator('#accountModal .modal-card').boundingBox();
      assert.ok(accBox && accBox.x >= 0 && accBox.x + accBox.width <= 390 && accBox.height <= 844);
      await page.click('#closeAccountModalBtn');

      await page.setViewportSize({ width: 1280, height: 800 });

      // 10. Account Settings Modal: Password visibility toggle & Change Password flow in Chrome
      await page.click('#accountSettingsBtn');
      await page.waitForSelector('#accountModal.open');
      await page.fill('#currentPasswordInput', 'WrongCurrPass1!');
      await page.fill('#newPasswordInput', 'RotatedE2EPass456!');
      await page.fill('#confirmNewPasswordInput', 'RotatedE2EPass456!');
      const newPwToggle = '[data-password-toggle][aria-controls="newPasswordInput"]';
      await page.click(newPwToggle);
      assert.equal(await page.getAttribute('#newPasswordInput', 'type'), 'text');
      assert.equal(await page.inputValue('#newPasswordInput'), 'RotatedE2EPass456!');
      await page.click('#savePasswordBtn');
      await page.waitForSelector('#accountModalError.show');
      assert.match(await page.textContent('#accountModalError'), /Current password is incorrect/);

      await page.fill('#currentPasswordInput', 'E2EStrongPass123!');
      await page.click('#savePasswordBtn');
      await page.waitForSelector('#accountModalSuccess.show');
      assert.match(await page.textContent('#accountModalSuccess'), /Password updated successfully/);
      await page.click('#closeAccountModalBtn');

      // 11. Sign out -> redirects to login & protected API rejects unauthenticated access
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      const unauthStatus = await page.evaluate(async () => (await fetch('/api/projects')).status);
      assert.equal(unauthStatus, 401);

      await page.goto(`${baseUrl}/dashboard.html`, { waitUntil: 'domcontentloaded' });
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      // 12. Sign back in cleanly with the updated password + test Sign In password toggle
      await page.click('#tabSignIn');
      await page.fill('#signinEmail', 'e2e@example.com');
      await page.fill('#signinPass', 'RotatedE2EPass456!');
      const signinToggle = '[data-password-toggle][aria-controls="signinPass"]';
      await page.click(signinToggle);
      assert.equal(await page.getAttribute('#signinPass', 'type'), 'text');
      assert.equal(await page.inputValue('#signinPass'), 'RotatedE2EPass456!');
      await page.click('#signInSubmitBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '1');
    } finally {
      await context.close();
    }
  });

  it('supports Google OAuth registration, cancellation error notice, Google-only Set Password, and verified account linking in Chrome', async () => {
    await resetDatabaseTables(serverCtx.pool);
    const context = await browser.newContext();
    await context.route(/^https:\/\/fonts\.(googleapis|gstatic)\.com\/.*/i, (route) => route.abort());
    const page = await context.newPage();

    try {
      // 1. Cancelled Google OAuth shows user-friendly alert on login.html
      mockGoogle.setNextIdentity({ cancel: true });
      await page.goto(`${baseUrl}/login.html?mode=signin`, { waitUntil: 'domcontentloaded' });
      await page.click('#googleAuthBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });
      await page.waitForSelector('#authError.show');
      assert.match(await page.textContent('#authError'), /cancelled/i);

      // 2. New user clicks Continue with Google -> authenticates -> opens Account Settings -> Set Password
      mockGoogle.setNextIdentity({
        sub: 'e2e-google-sub-nova',
        email: 'nova.google@example.com',
        name: 'Nova Google',
      });
      await page.click('#googleAuthBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.waitForFunction(() =>
        (document.getElementById('dashUserLabel')?.textContent || '').includes('nova.google@example.com')
      );

      // Account settings shows "Set Password" (no Current Password asked)
      await page.click('#accountSettingsBtn');
      await page.waitForSelector('#accountModal.open');
      assert.equal(await page.isVisible('#setPasswordSection'), true);
      assert.equal(await page.isVisible('#changePasswordSection'), false);
      assert.equal(await page.isVisible('#setPasswordForm'), true);

      await page.fill('#setNewPasswordInput', 'NovaLocalPass789!');
      await page.fill('#setConfirmPasswordInput', 'NovaLocalPass789!');
      await page.click('#saveSetPasswordBtn');
      await page.waitForSelector('#accountModalSuccess.show');
      assert.match(await page.textContent('#accountModalSuccess'), /Password created successfully/i);
      await page.click('#closeAccountModalBtn');

      // Sign out and sign in with newly set local password, then sign out and sign in with Google again
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });
      await page.click('#tabSignIn');
      await page.fill('#signinEmail', 'nova.google@example.com');
      await page.fill('#signinPass', 'NovaLocalPass789!');
      await page.click('#signInSubmitBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      await page.click('#googleAuthBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      // 3. Existing local password account links Google ONLY after verifying password
      await page.click('#tabSignUp');
      await page.fill('#signupName', 'Local Target');
      await page.fill('#signupEmail', 'localfirst@example.com');
      await page.fill('#signupPass', 'LocalFirst99!');
      await page.fill('#signupConfirm', 'LocalFirst99!');
      await page.click('#signUpSubmitBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      mockGoogle.setNextIdentity({
        sub: 'e2e-google-sub-linked',
        email: 'localfirst@example.com',
        name: 'Local Target',
      });
      await page.click('#googleAuthBtn');
      await page.waitForSelector('#googleLinkPanel:not([hidden])', { timeout: 10000 });
      assert.match(await page.textContent('#googleLinkDesc'), /localfirst@example\.com/);

      // Reject wrong password on link panel
      await page.fill('#linkAccountPass', 'WrongPass1!');
      await page.click('#confirmGoogleLinkBtn');
      await page.waitForSelector('#authError.show');
      assert.match(await page.textContent('#authError'), /Incorrect password/i);

      // Correct password links Google identity cleanly and signs in
      await page.fill('#linkAccountPass', 'LocalFirst99!');
      await page.click('#confirmGoogleLinkBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.waitForFunction(() =>
        (document.getElementById('dashUserLabel')?.textContent || '').includes('localfirst@example.com')
      );
    } finally {
      await context.close();
    }
  });
});
