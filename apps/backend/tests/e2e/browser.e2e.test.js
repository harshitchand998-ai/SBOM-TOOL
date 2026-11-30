import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { chromium } from 'playwright-core';
import { startServer } from '../../server.js';
import {
  createIsolatedTestPostgres,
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

describe('Playwright Browser End-to-End Tests (Auth, Projects, SBOM Scan, Comparison & Downloads)', () => {
  let pgCluster;
  let serverCtx;
  let baseUrl;
  let browser;
  let tmpUploadRoot;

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
    if (pgCluster) await pgCluster.cleanup();
    if (tmpUploadRoot) fs.rmSync(tmpUploadRoot, { recursive: true, force: true });
  });

  it('completes full user journey: auth -> projects -> isolation -> scans -> errors -> compare -> downloads -> logout', async () => {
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

    try {
      // 1. Register new user in /login.html -> redirects to /dashboard.html
      await page.goto(`${baseUrl}/login.html?mode=signup`, { waitUntil: 'domcontentloaded' });
      await page.fill('#signupName', 'E2E Security Lead');
      await page.fill('#signupEmail', 'e2e@example.com');
      await page.fill('#signupPass', 'E2EStrongPass123!');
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

      // 5. Upload Scan #1 (v1) via file chooser on #pickFilesBtn -> poll -> verify views
      const [chooser1] = await Promise.all([
        page.waitForEvent('filechooser'),
        page.click('#pickFilesBtn'),
      ]);
      await chooser1.setFiles(v1Files);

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

      // 6. Upload Scan #2 (v2)
      const [chooser2] = await Promise.all([
        page.waitForEvent('filechooser'),
        page.click('#pickFilesBtn'),
      ]);
      await chooser2.setFiles(v2Files);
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
      await page.setInputFiles('#filesInput', v1Files);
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
        await page.setInputFiles('#filesInput', fileList);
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
      await page.setInputFiles('#filesInput', partialOsvFiles);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '7' &&
          (document.getElementById('historyList')?.textContent || '').includes('INCOMPLETE OSV'),
        null,
        { timeout: 15000 }
      );
      await page.click('#resultTabs [data-tab="vulnerabilities"]');
      assert.match(await page.textContent('#resultStage'), /Incomplete Vulnerability Verification/i);

      // Trigger two quick scans to exceed historyLimit (8) and exercise UI pagination
      await page.setInputFiles('#filesInput', v2Files);
      await page.waitForFunction(
        () => document.getElementById('historyCount')?.textContent === '8' &&
          document.getElementById('downloadBomBtn')?.disabled === false,
        null,
        { timeout: 15000 }
      );
      await page.setInputFiles('#filesInput', v2Files);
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

      // Open dropdown & modal at 390px mobile to verify viewport fit
      await page.click('#projectSelect');
      const ddBox = await page.locator('#projectListbox').boundingBox();
      assert.ok(ddBox && ddBox.x >= 0 && ddBox.x + ddBox.width <= 390);
      await page.keyboard.press('Escape');

      await page.click('#deleteProjectBtn');
      const modalBox = await page.locator('#deleteProjectModal .modal-card').boundingBox();
      assert.ok(modalBox && modalBox.x >= 0 && modalBox.x + modalBox.width <= 390 && modalBox.height <= 844);
      await page.click('#cancelDeleteModalBtn');
      await page.setViewportSize({ width: 1280, height: 800 });

      // 10. Sign out -> redirects to login & protected API rejects unauthenticated access
      await page.click('#signOutBtn');
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      const unauthStatus = await page.evaluate(async () => (await fetch('/api/projects')).status);
      assert.equal(unauthStatus, 401);

      await page.goto(`${baseUrl}/dashboard.html`, { waitUntil: 'domcontentloaded' });
      await page.waitForURL('**/login.html**', { timeout: 10000 });

      // 11. Sign back in cleanly
      await page.click('#tabSignIn');
      await page.fill('#signinEmail', 'e2e@example.com');
      await page.fill('#signinPass', 'E2EStrongPass123!');
      await page.click('#signInSubmitBtn');
      await page.waitForURL('**/dashboard.html**', { timeout: 10000 });
      await page.waitForFunction(() => document.getElementById('projectCount')?.textContent === '1');
    } finally {
      await context.close();
    }
  });
});
