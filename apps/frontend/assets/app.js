/**
 * Agentic SBOM Landing Page Controller
 * Handles preloader, pixel sky switcher, auth CTA linking, pipeline chapters, docs tabs, and FAQ accordion.
 */
(function () {
  'use strict';

  let activeDoc = 'install';
  let skyController = null;

  const DOC_SECTIONS = {
    install: {
      title: 'Prerequisites & Installation',
      desc: 'Requires Node.js >= 18.0.0. Run directly via npx with zero global install, install globally for any repository, or add as a programmatic library dependency.',
      code: `<span class="cmd-comment"># Zero-install execution on any npm workspace</span>
npx npm-sbom-tool scan .
npx npm-sbom-tool audit . --full

<span class="cmd-comment"># Global CLI installation</span>
npm install -g npm-sbom-tool
sbom-tool --help

<span class="cmd-comment"># Local development setup from repository</span>
npm install
npm run check
npm test`,
      copyText: 'npx npm-sbom-tool audit . --full',
      notes: [
        'Supports npm package-lock.json v2 and v3 (including npm workspaces).',
        'Uses Node.js native test runner (node --test) across 540+ verification tests.'
      ]
    },
    cli: {
      title: 'CLI Commands: scan, sbom & audit',
      desc: 'Three composable commands handle project discovery, validated CycloneDX 1.7 generation, OSV vulnerability scanning, and multi-file executive reports.',
      code: `<span class="cmd-comment"># 1. Scan repository structure &amp; resolve dependency tree</span>
sbom-tool scan ./my-app

<span class="cmd-comment"># 2. Generate &amp; validate CycloneDX 1.7 SBOM</span>
sbom-tool sbom ./my-app --out ./sbom.cdx.json

<span class="cmd-comment"># 3. Full security &amp; anomaly audit against OSV.dev</span>
sbom-tool audit ./my-app --full --out-dir ./reports

<span class="cmd-comment"># Compare against baseline SBOM release</span>
sbom-tool audit ./my-app --baseline ./prev-sbom.cdx.json`,
      copyText: 'sbom-tool sbom ./my-app --out ./sbom.cdx.json',
      notes: [
        'scan: Inspects manifests, lockfile integrity, and workspace topology.',
        'sbom: Emits schema-validated CycloneDX 1.7 JSON with PURLs and SHA-512 hashes.',
        'audit: Combines OSV vulnerability findings, severity counts, and structural anomalies.'
      ]
    },
    api: {
      title: 'Programmatic Node.js Engine API',
      desc: 'Import the underlying SBOM scanner, generator, validator, and auditor directly into custom DevSecOps pipelines or CI release gates.',
      code: `<span class="cmd-accent">import</span> { executeSbomPipeline, scanProject, validateCycloneDx } <span class="cmd-accent">from</span> 'npm-sbom-tool';

<span class="cmd-comment">// Scan a local repository and build its CycloneDX 1.7 BOM</span>
<span class="cmd-accent">const</span> scan = <span class="cmd-accent">await</span> scanProject('./fixtures/simple-project');
<span class="cmd-accent">const</span> validation = validateCycloneDx(scan.bom);

<span class="cmd-comment">// Run unified workflow (SBOM + OSV + Anomalies + Delta)</span>
<span class="cmd-accent">const</span> report = <span class="cmd-accent">await</span> executeSbomPipeline({
  projectPath: './my-service',
  includeVulnerabilities: true,
  includeAnomalies: true
});`,
      copyText: "import { executeSbomPipeline, scanProject } from 'npm-sbom-tool';",
      notes: [
        'All core modules export deterministic async functions with structured error codes.',
        'Strict validation guarantees invalid BOM states never pass silently.'
      ]
    },
    codes: {
      title: 'Exit Codes, Limits & Safeguards',
      desc: 'Predictable exit status codes make it straightforward to gate pull requests or CI deployments on critical vulnerabilities and malformed lockfiles.',
      code: `<span class="cmd-comment"># Exit code matrix for CI pipelines</span>
0   <span class="cmd-accent">SUCCESS</span>       Clean SBOM / audit passed without policy violations
1   <span class="cmd-accent">VULNERABLE</span>    Critical/high OSV findings or failing threshold matched
2   <span class="cmd-accent">INVALID_INPUT</span> Missing package-lock.json, lockfile v1, Yarn/pnpm, or schema failure`,
      copyText: 'sbom-tool audit . || echo "Exit code: $?"',
      notes: [
        'Lockfile v1, Yarn, and pnpm are cleanly detected and reported via UNSUPPORTED_* codes.',
        'Non-SemVer Git/URL dependencies are preserved in BOM and flagged as unable-to-evaluate rather than misclassified.'
      ]
    }
  };

  function init() {
    if (window.AgenticScene) {
      window.AgenticScene.runEnsoPreloader();
      skyController = window.AgenticScene.initPixelHorizon('heroCanvas');
    }

    syncSessionCtas();
    setupSkySwitcher();
    setupChapters();
    setupDocs();
    setupFaq();
  }

  async function syncSessionCtas() {
    try {
      localStorage.removeItem('sbom_accounts_v1');
      localStorage.removeItem('sbom_auth_session_v1');
      localStorage.removeItem('sbom_user_email');
    } catch {
      // ignore storage access issues
    }

    try {
      const doFetch = window.AgenticConfig ? window.AgenticConfig.apiFetch : fetch;
      const res = await doFetch('/api/auth/me', {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      if (data && data.authenticated && data.user && data.user.email) {
        const authBtn = document.getElementById('heroAuthBtn');
        const startBtn = document.getElementById('heroStartBtn');
        const barCta = document.getElementById('heroBarCta');
        const pipeBtn = document.getElementById('pipelineStartBtn');
        if (authBtn) {
          authBtn.href = 'dashboard.html';
          authBtn.textContent = 'Open Dashboard →';
        }
        if (startBtn) {
          startBtn.href = 'dashboard.html';
          startBtn.textContent = 'Open Scan Dashboard →';
        }
        if (barCta) {
          barCta.href = 'dashboard.html';
          barCta.innerHTML = '<span>⊕ Open Scan Dashboard to upload folders &amp; inspect history →</span>';
        }
        if (pipeBtn) {
          pipeBtn.href = 'dashboard.html';
          pipeBtn.textContent = 'Open Scan Dashboard →';
        }
      }
    } catch {
      // ignore if landing page is loaded without backend API
    }
  }

  function setupSkySwitcher() {
    const paramSky = new URLSearchParams(window.location.search).get('sky');
    const activeSky = ['morning', 'day', 'sunset', 'night'].includes(paramSky) ? paramSky : 'sunset';
    document.querySelectorAll('.sky-btn[data-sky]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.sky === activeSky);
      btn.addEventListener('click', () => {
        document.querySelectorAll('.sky-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        if (skyController) skyController.setMode(btn.dataset.sky);
      });
    });
  }

  function setupChapters() {
    document.querySelectorAll('#chapterList .chapter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('#chapterList .chapter-btn').forEach((b) => {
          b.classList.remove('active');
          const sign = b.querySelector('.chapter-btn-row span:last-child');
          if (sign) sign.textContent = '+';
        });
        btn.classList.add('active');
        const sign = btn.querySelector('.chapter-btn-row span:last-child');
        if (sign) sign.textContent = '−';
      });
    });
  }

  function setupDocs() {
    document.querySelectorAll('#docsNav .docs-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('#docsNav .docs-tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        activeDoc = tab.dataset.doc;
        renderDocsPanel();
      });
    });
    renderDocsPanel();
  }

  function renderDocsPanel() {
    const doc = DOC_SECTIONS[activeDoc] || DOC_SECTIONS.install;
    const host = document.getElementById('docsContent');
    if (!host) return;

    host.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap;">
        <div>
          <div class="eyebrow-label" style="margin-bottom:4px;">DOCUMENTATION</div>
          <h3 style="margin:0 0 8px; font-family:var(--serif); font-size:30px; line-height:1.08; color:var(--ink-strong);">${doc.title}</h3>
        </div>
        <button type="button" class="btn btn-paper btn-sm" id="copyDocSnippet">Copy Snippet</button>
      </div>
      <p style="margin:0; font-size:14px; color:var(--ink-soft); line-height:1.55;">${doc.desc}</p>
      <pre class="docs-code-block"><code>${doc.code}</code></pre>
      <div style="display:flex; flex-direction:column; gap:7px;">
        ${doc.notes.map((n) => `
          <div style="display:flex; align-items:flex-start; gap:8px; font-size:13px; color:var(--ink-soft);">
            <span style="color:var(--vermillion); font-family:var(--mono);">■</span>
            <span>${n}</span>
          </div>
        `).join('')}
      </div>
    `;

    document.getElementById('copyDocSnippet')?.addEventListener('click', () => {
      copyText(doc.copyText, doc.title);
    });
  }

  function setupFaq() {
    document.querySelectorAll('#faqStack .faq-trigger').forEach((trigger) => {
      trigger.addEventListener('click', () => {
        const item = trigger.closest('.faq-item');
        const wasOpen = item.classList.contains('open');
        document.querySelectorAll('#faqStack .faq-item').forEach((el) => {
          el.classList.remove('open');
          const ic = el.querySelector('.faq-icon');
          if (ic) ic.textContent = '+';
        });
        if (!wasOpen) {
          item.classList.add('open');
          const ic = item.querySelector('.faq-icon');
          if (ic) ic.textContent = '−';
        }
      });
    });
  }

  function copyText(text, label) {
    navigator.clipboard.writeText(text).then(() => {
      showToast(`Copied ${label || 'value'} to clipboard`);
    }).catch(() => {
      showToast('Clipboard copy unavailable');
    });
  }

  function showToast(msg) {
    const toast = document.getElementById('toastNotice');
    const text = document.getElementById('toastText');
    if (!toast || !text) return;
    text.textContent = msg;
    toast.classList.add('show');
    window.clearTimeout(toast._t);
    toast._t = window.setTimeout(() => toast.classList.remove('show'), 2600);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
