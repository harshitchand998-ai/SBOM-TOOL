/**
 * Agentic SBOM Authenticated Dashboard Controller (Phase 2 — PostgreSQL + Real Engine API)
 * Handles session verification, project CRUD, secure npm upload, async scan polling,
 * real CycloneDX 1.7 / OSV / anomaly rendering, and persistent project scan history.
 */
(function () {
  'use strict';

  document.documentElement.style.visibility = 'hidden';

  // Remove legacy insecure localStorage data from pre-backend prototypes
  try {
    const keysToDelete = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (
        k === 'sbom_accounts_v1' ||
        k === 'sbom_auth_session_v1' ||
        k === 'sbom_user_email' ||
        (k && k.startsWith('sbom_scan_history_v1:'))
      ) {
        keysToDelete.push(k);
      }
    }
    keysToDelete.forEach((k) => localStorage.removeItem(k));
  } catch {
    // ignore storage access issues
  }

  const ALLOWED_FILENAMES = new Set([
    'package.json',
    'package-lock.json',
    'npm-shrinkwrap.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'bun.lock',
    'bun.lockb',
  ]);

  const IGNORED_PATH_SEGMENTS = new Set([
    'node_modules',
    '.git',
    '.hg',
    '.svn',
    '.next',
    '.nuxt',
    'dist',
    'build',
    'coverage',
  ]);

  const FORBIDDEN_FILE_PATTERNS = [
    /^\.env(?:\..+)?$/i,
    /^\.npmrc$/i,
    /^id_rsa(?:\.pub)?$/i,
    /^id_ed25519(?:\.pub)?$/i,
    /\.(?:pem|key|p12|pfx|crt|sqlite|sqlite3|db|exe|dll|so|dylib|sh|bat|cmd|ps1)$/i,
  ];

  const state = {
    session: null,
    projects: [],
    activeProjectId: null,
    scans: [],
    completedScans: [],
    savedComparisons: [],
    historyLimit: 8,
    historyOffset: 0,
    historyTotal: 0,
    activeScanId: null,
    activeResults: null,
    activeTab: 'overview',
    searchQuery: '',
    depTypeFilter: 'all',
    selectedNodeRef: null,
    compareSourceId: null,
    compareTargetId: null,
    compareLoading: false,
    compareError: null,
    compareResult: null,
    pollTimer: null,
    uploadLimits: {
      maxUploadSizeMb: 25,
      maxUploadFiles: 500,
    },
    uploadItems: [],
    uploadSkippedCount: 0,
    uploadInFlight: false,
    uploadSuccess: false,
  };

  let skyController = null;

  const resolveApiUrl = (apiPath) => (window.AgenticConfig ? window.AgenticConfig.apiUrl(apiPath) : apiPath);

  async function apiJson(url, options = {}) {
    const res = await fetch(resolveApiUrl(url), {
      credentials: 'include',
      cache: 'no-store',
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.code = data.code;
      throw err;
    }
    return data;
  }

  async function verifyAuthenticatedUser() {
    try {
      const res = await fetch(resolveApiUrl('/api/auth/me'), {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });
      if (!res.ok) return null;
      const data = await res.json().catch(() => null);
      if (data && data.authenticated && data.user && data.user.email) {
        return data.user;
      }
      return null;
    } catch {
      return null;
    }
  }

  async function init() {
    const authUser = await verifyAuthenticatedUser();
    if (!authUser) {
      window.location.replace('login.html?mode=signin');
      return;
    }

    state.session = authUser;
    document.documentElement.style.visibility = '';

    if (window.AgenticScene) {
      skyController = window.AgenticScene.initPixelHorizon('dashCanvas');
    }

    if (window.AgenticPasswordToggle) {
      window.AgenticPasswordToggle.initPasswordToggles(document);
    }

    setupHeader();
    setupSkySwitcher();
    setupDeleteModal();
    setupAccountModal();
    setupUploadModal();
    setupProjectControls();
    setupUploadControls();
    setupResultTabs();

    await Promise.all([
      loadProjects(true),
      loadUploadLimitsConfig(),
    ]);

    handleAuthUrlNotices();
  }

  const openDropdowns = new Set();

  function closeAllDropdowns(exceptWrap = null) {
    openDropdowns.forEach((closeFn) => closeFn(exceptWrap));
  }

  document.addEventListener('pointerdown', (e) => {
    if (!e.target.closest?.('.px-select')) closeAllDropdowns();
  });

  function customDropdownMarkup({ wrapId, id, menuId, ariaLabel, placeholder, disabled }) {
    return `
      <div id="${escapeAttr(wrapId)}" class="px-select">
        <button type="button" id="${escapeAttr(id)}" class="px-select-trigger" aria-haspopup="listbox" aria-expanded="false" aria-controls="${escapeAttr(menuId)}" aria-label="${escapeAttr(ariaLabel)}" ${disabled ? 'disabled' : ''}>
          <span class="px-select-value">${escapeHtml(placeholder || 'Select...')}</span>
          <span class="px-select-caret" aria-hidden="true">▾</span>
        </button>
        <div id="${escapeAttr(menuId)}" class="px-select-menu" role="listbox" aria-label="${escapeAttr(ariaLabel)}" tabindex="-1" hidden></div>
      </div>
    `;
  }

  function bindCustomDropdown(wrapEl, { items, value, placeholder, disabled = false, onSelect }) {
    const trigger = wrapEl?.querySelector('.px-select-trigger');
    const labelEl = wrapEl?.querySelector('.px-select-value');
    const menu = wrapEl?.querySelector('.px-select-menu');
    if (!trigger || !labelEl || !menu) return;

    const selected = items.find((it) => it.value === value) || null;
    labelEl.textContent = selected ? selected.triggerText : (placeholder || 'Select...');
    trigger.disabled = Boolean(disabled) || items.length === 0;

    menu.innerHTML = items.map((it, idx) => {
      const isSel = it.value === value;
      return `
        <div class="px-select-opt" role="option" id="${escapeAttr(menu.id)}-opt-${idx}" data-value="${escapeAttr(it.value)}" aria-selected="${isSel ? 'true' : 'false'}">
          <span class="px-select-opt-main">
            ${isSel ? '<span aria-hidden="true" style="color:var(--vermillion);">◆</span>' : '<span aria-hidden="true" style="opacity:0;">◆</span>'}
            <span class="px-select-opt-name">${escapeHtml(it.label)}</span>
          </span>
          ${it.meta ? `<span class="px-select-opt-meta">${escapeHtml(it.meta)}</span>` : ''}
        </div>
      `;
    }).join('');

    let activeIdx = Math.max(0, items.findIndex((it) => it.value === value));

    const highlight = (idx) => {
      const opts = menu.querySelectorAll('.px-select-opt');
      if (opts.length === 0) return;
      activeIdx = ((idx % opts.length) + opts.length) % opts.length;
      opts.forEach((o, i) => o.classList.toggle('kb-active', i === activeIdx));
      const activeOpt = opts[activeIdx];
      trigger.setAttribute('aria-activedescendant', activeOpt.id);
      activeOpt.scrollIntoView({ block: 'nearest' });
    };

    const setOpen = (open) => {
      if (open && trigger.disabled) return;
      if (open) closeAllDropdowns(wrapEl);
      menu.hidden = !open;
      trigger.setAttribute('aria-expanded', String(open));
      wrapEl.closest('.paper-card')?.classList.toggle('dd-open', open);
      if (open) {
        highlight(Math.max(0, items.findIndex((it) => it.value === value)));
      } else {
        trigger.removeAttribute('aria-activedescendant');
      }
    };

    wrapEl._ddState = { items, setOpen, onSelect, highlight, getActive: () => activeIdx };
    if (wrapEl._ddBound) return;
    wrapEl._ddBound = true;
    openDropdowns.add((except) => {
      if (wrapEl !== except) wrapEl._ddState?.setOpen(false);
    });

    trigger.addEventListener('click', () => {
      setOpen(menu.hidden);
    });

    menu.addEventListener('click', (e) => {
      const opt = e.target.closest('.px-select-opt');
      if (!opt) return;
      const picked = opt.dataset.value;
      wrapEl._ddState.setOpen(false);
      trigger.focus();
      wrapEl._ddState.onSelect(picked);
    });

    wrapEl.addEventListener('keydown', (e) => {
      const st = wrapEl._ddState;
      const isOpen = !menu.hidden;
      if (e.key === 'Escape') {
        if (isOpen) {
          e.preventDefault();
          st.setOpen(false);
          trigger.focus();
        }
        return;
      }
      if (!isOpen && (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        st.setOpen(true);
        return;
      }
      if (!isOpen) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        st.highlight(st.getActive() + 1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        st.highlight(st.getActive() - 1);
      } else if (e.key === 'Home') {
        e.preventDefault();
        st.highlight(0);
      } else if (e.key === 'End') {
        e.preventDefault();
        st.highlight(st.items.length - 1);
      } else if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        const chosen = st.items[st.getActive()];
        st.setOpen(false);
        trigger.focus();
        if (chosen) st.onSelect(chosen.value);
      } else if (e.key === 'Tab') {
        st.setOpen(false);
      }
    });
  }

  function renderAvatarContainer(el, user) {
    if (!el || !user) return;
    const initials = (user.name || 'OP')
      .split(/\s+/)
      .map((p) => p[0] || '')
      .join('')
      .slice(0, 2)
      .toUpperCase() || 'OP';

    if (typeof user.profileImage === 'string' && user.profileImage.startsWith('https://')) {
      const img = document.createElement('img');
      img.src = user.profileImage;
      img.alt = user.name || 'User avatar';
      img.referrerPolicy = 'no-referrer';
      img.addEventListener('error', () => {
        el.textContent = initials;
      });
      el.textContent = '';
      el.appendChild(img);
    } else {
      el.textContent = initials;
    }
  }

  function syncHeaderUser() {
    const labelEl = document.getElementById('dashUserLabel');
    const avEl = document.getElementById('dashAvatar');
    const metaEl = document.getElementById('dashSessionMeta');

    if (labelEl) labelEl.textContent = `${state.session.name} (${state.session.email})`;
    renderAvatarContainer(avEl, state.session);
    if (metaEl) {
      metaEl.textContent = `SIGNED IN AS ${state.session.email.toUpperCase()} · POSTGRESQL + CYCLONEDX 1.7`;
    }
  }

  function setupHeader() {
    syncHeaderUser();

    const reauthBtn = document.getElementById('googleReauthBtn');
    if (reauthBtn) {
      reauthBtn.href = resolveApiUrl('/api/auth/google?intent=reauth');
    }

    const doSignOut = async () => {
      stopPolling();
      try {
        await fetch(resolveApiUrl('/api/auth/logout'), {
          method: 'POST',
          credentials: 'include',
        });
      } catch {
        // redirect even if logout network call fails
      }
      window.location.href = 'login.html?mode=signin';
    };

    document.getElementById('signOutBtn')?.addEventListener('click', doSignOut);
    document.getElementById('footerSignOutBtn')?.addEventListener('click', doSignOut);
    document.getElementById('accountSettingsBtn')?.addEventListener('click', () => openAccountModal());
    document.getElementById('footerAccountBtn')?.addEventListener('click', () => openAccountModal());
  }

  async function loadUploadLimitsConfig() {
    try {
      const data = await apiJson('/api/auth/providers');
      if (data?.upload) {
        const mb = Number(data.upload.maxUploadSizeMb);
        const files = Number(data.upload.maxUploadFiles);
        if (Number.isFinite(mb) && mb > 0) state.uploadLimits.maxUploadSizeMb = mb;
        if (Number.isFinite(files) && files > 0) state.uploadLimits.maxUploadFiles = files;
        const limitsEl = document.getElementById('uploadLimitsText');
        if (limitsEl) {
          limitsEl.innerHTML = `Supported: <code>package.json</code>, <code>package-lock.json</code> (v2/v3), <code>npm-shrinkwrap.json</code> · Up to ${state.uploadLimits.maxUploadFiles} files / ${state.uploadLimits.maxUploadSizeMb} MB`;
        }
      }
    } catch {
      // preserve safe defaults
    }
  }

  function handleAuthUrlNotices() {
    const params = new URLSearchParams(window.location.search);
    const shouldOpenAccount = params.get('account') === '1';
    const reauth = params.get('reauth');
    const oauthError = params.get('oauth_error');

    if (shouldOpenAccount || reauth || oauthError) {
      try {
        const cleanUrl = new URL(window.location.href);
        cleanUrl.searchParams.delete('account');
        cleanUrl.searchParams.delete('reauth');
        cleanUrl.searchParams.delete('oauth_error');
        window.history.replaceState({}, '', cleanUrl.pathname + cleanUrl.search);
      } catch {
        // ignore history cleanup errors
      }
      openAccountModal({
        successMessage: reauth === 'verified'
          ? 'Google identity verified. You may now set a local password below.'
          : '',
        errorMessage: oauthError
          ? 'Google verification could not be completed. Please try verifying again.'
          : '',
      });
    }
  }

  function setupSkySwitcher() {
    document.querySelectorAll('.sky-btn[data-sky]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.sky-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        document.documentElement.dataset.sky = btn.dataset.sky;
        if (skyController) skyController.setMode(btn.dataset.sky);
      });
    });
  }

  function trapTabInContainer(container, event) {
    if (event.key !== 'Tab' || !container) return;
    const focusables = Array.from(
      container.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])')
    ).filter((el) => !el.hidden && el.offsetParent !== null);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  let accountReturnFocusEl = null;

  function setAccountAlert(type, message) {
    const errEl = document.getElementById('accountModalError');
    const okEl = document.getElementById('accountModalSuccess');
    if (errEl) {
      errEl.textContent = type === 'error' && message ? message : '';
      errEl.classList.toggle('show', type === 'error' && Boolean(message));
    }
    if (okEl) {
      okEl.textContent = type === 'success' && message ? message : '';
      okEl.classList.toggle('show', type === 'success' && Boolean(message));
    }
  }

  function syncAccountModalView() {
    const user = state.session;
    if (!user) return;

    renderAvatarContainer(document.getElementById('accountModalAvatar'), user);
    const nameEl = document.getElementById('accountModalName');
    const emailEl = document.getElementById('accountModalEmail');
    const providerEl = document.getElementById('accountProviderBadge');
    if (nameEl) nameEl.textContent = user.name || 'Operator';
    if (emailEl) emailEl.textContent = user.email || '';

    if (providerEl) {
      const provider = user.authProvider || 'local';
      if (provider === 'google') {
        providerEl.textContent = 'GOOGLE OAUTH';
        providerEl.className = 'pill pill-low';
      } else if (provider === 'local+google') {
        providerEl.textContent = 'GOOGLE + PASSWORD';
        providerEl.className = 'pill pill-clean';
      } else {
        providerEl.textContent = 'EMAIL + PASSWORD';
        providerEl.className = 'pill pill-low';
      }
    }

    const changeSec = document.getElementById('changePasswordSection');
    const setSec = document.getElementById('setPasswordSection');
    const reauthBox = document.getElementById('setPasswordReauthBox');
    const setForm = document.getElementById('setPasswordForm');

    if (user.hasPassword) {
      if (changeSec) changeSec.hidden = false;
      if (setSec) setSec.hidden = true;
    } else {
      if (changeSec) changeSec.hidden = true;
      if (setSec) setSec.hidden = false;
      const canSetNow = Boolean(user.reauthVerified);
      if (reauthBox) reauthBox.hidden = canSetNow;
      if (setForm) setForm.hidden = !canSetNow;
    }
  }

  function openAccountModal(options = {}) {
    const modal = document.getElementById('accountModal');
    if (!modal) return;
    accountReturnFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    syncAccountModalView();
    setAccountAlert('', '');
    if (options.errorMessage) setAccountAlert('error', options.errorMessage);
    if (options.successMessage) setAccountAlert('success', options.successMessage);

    document.getElementById('changePasswordForm')?.reset();
    document.getElementById('setPasswordForm')?.reset();
    window.AgenticPasswordToggle?.resetPasswordVisibility(modal);

    closeAllDropdowns();
    setBackgroundInert(true);
    document.body.style.overflow = 'hidden';
    modal.hidden = false;
    modal.classList.add('open');

    const closeBtn = document.getElementById('closeAccountModalBtn');
    const targetInput = state.session?.hasPassword
      ? document.getElementById('currentPasswordInput')
      : (state.session?.reauthVerified
        ? document.getElementById('setNewPasswordInput')
        : document.getElementById('googleReauthBtn'));
    (targetInput && !targetInput.hidden ? targetInput : closeBtn)?.focus();
  }

  function closeAccountModal(restoreFocus = true) {
    const modal = document.getElementById('accountModal');
    if (!modal || modal.hidden) return;
    modal.classList.remove('open');
    modal.hidden = true;
    setBackgroundInert(false);
    document.body.style.overflow = '';
    window.AgenticPasswordToggle?.resetPasswordVisibility(modal);
    if (restoreFocus) {
      (accountReturnFocusEl || document.getElementById('accountSettingsBtn'))?.focus();
    }
    accountReturnFocusEl = null;
  }

  function validateClientPasswordStrength(password) {
    if (!password || password.length < 8) {
      return 'Password must be at least 8 characters long.';
    }
    if (password.length > 128) {
      return 'Password must not exceed 128 characters.';
    }
    if (!/[A-Za-z]/.test(password) || !/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(password)) {
      return 'Password must include at least one letter and one number or symbol.';
    }
    return null;
  }

  function setupAccountModal() {
    const modal = document.getElementById('accountModal');
    const closeBtn = document.getElementById('closeAccountModalBtn');
    const cancelChangeBtn = document.getElementById('cancelChangePasswordBtn');
    const cancelSetBtn = document.getElementById('cancelSetPasswordBtn');
    const changeForm = document.getElementById('changePasswordForm');
    const setForm = document.getElementById('setPasswordForm');
    if (!modal) return;

    closeBtn?.addEventListener('click', () => closeAccountModal(true));
    cancelChangeBtn?.addEventListener('click', () => closeAccountModal(true));
    cancelSetBtn?.addEventListener('click', () => closeAccountModal(true));
    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeAccountModal(true);
    });

    modal.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeAccountModal(true);
        return;
      }
      trapTabInContainer(modal, e);
    });

    changeForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      setAccountAlert('', '');

      const currentPassword = document.getElementById('currentPasswordInput')?.value || '';
      const newPassword = document.getElementById('newPasswordInput')?.value || '';
      const confirmNewPassword = document.getElementById('confirmNewPasswordInput')?.value || '';
      const saveBtn = document.getElementById('savePasswordBtn');

      if (!currentPassword) {
        setAccountAlert('error', 'Current password is required.');
        return;
      }
      const weakErr = validateClientPasswordStrength(newPassword);
      if (weakErr) {
        setAccountAlert('error', weakErr);
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setAccountAlert('error', 'New password and confirmation do not match.');
        return;
      }
      if (currentPassword === newPassword) {
        setAccountAlert('error', 'New password must be different from your current password.');
        return;
      }

      const originalLabel = saveBtn.textContent;
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';

      try {
        const res = await apiJson('/api/auth/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword, newPassword, confirmNewPassword }),
        });

        if (res.user) {
          state.session = { ...state.session, ...res.user };
          syncHeaderUser();
          syncAccountModalView();
        }
        changeForm.reset();
        window.AgenticPasswordToggle?.resetPasswordVisibility(modal);

        const revokedNote = res.revokedOtherSessions > 0
          ? ` Other active sessions signed out: ${res.revokedOtherSessions}.`
          : '';
        setAccountAlert('success', `Password updated successfully.${revokedNote}`);
        showToast('Password updated cleanly');
      } catch (err) {
        setAccountAlert('error', err.message || 'Unable to update password.');
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = originalLabel;
      }
    });

    setForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      setAccountAlert('', '');

      const newPassword = document.getElementById('setNewPasswordInput')?.value || '';
      const confirmNewPassword = document.getElementById('setConfirmPasswordInput')?.value || '';
      const saveBtn = document.getElementById('saveSetPasswordBtn');

      const weakErr = validateClientPasswordStrength(newPassword);
      if (weakErr) {
        setAccountAlert('error', weakErr);
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setAccountAlert('error', 'New password and confirmation do not match.');
        return;
      }

      const originalLabel = saveBtn.textContent;
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';

      try {
        const res = await apiJson('/api/auth/set-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ newPassword, confirmNewPassword }),
        });

        if (res.user) {
          state.session = { ...state.session, ...res.user };
          syncHeaderUser();
          syncAccountModalView();
        }
        setForm.reset();
        window.AgenticPasswordToggle?.resetPasswordVisibility(modal);
        setAccountAlert('success', res.message || 'Local password created. Google Sign-In remains active.');
        showToast('Local password set cleanly');
      } catch (err) {
        if (err.code === 'REAUTH_REQUIRED') {
          state.session.reauthVerified = false;
          syncAccountModalView();
        }
        setAccountAlert('error', err.message || 'Unable to set local password.');
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = originalLabel;
      }
    });
  }

  let modalTargetProject = null;
  let modalDeleteInFlight = false;

  function setBackgroundInert(inert) {
    document.querySelectorAll('.hero, .workspace, .night-footer').forEach((el) => {
      el.inert = inert;
    });
  }

  function closeDeleteModal(restoreFocus = true) {
    if (modalDeleteInFlight) return;
    const modal = document.getElementById('deleteProjectModal');
    if (!modal || modal.hidden) return;
    modal.classList.remove('open');
    modal.hidden = true;
    setBackgroundInert(false);
    document.body.style.overflow = '';
    modalTargetProject = null;
    if (restoreFocus) {
      const delBtn = document.getElementById('deleteProjectBtn');
      const target = delBtn && !delBtn.disabled ? delBtn : document.getElementById('toggleNewProjectBtn');
      target?.focus();
    }
  }

  function openDeleteModal(project) {
    const modal = document.getElementById('deleteProjectModal');
    const descEl = document.getElementById('deleteModalDesc');
    const errEl = document.getElementById('deleteModalError');
    const confirmBtn = document.getElementById('confirmDeleteProjectBtn');
    const cancelBtn = document.getElementById('cancelDeleteModalBtn');
    const closeBtn = document.getElementById('closeDeleteModalBtn');
    if (!modal || !project) return;

    modalTargetProject = project;
    modalDeleteInFlight = false;
    if (descEl) descEl.textContent = `Are you sure you want to delete "${project.name}" and all of its scan history?`;
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.remove('show');
    }
    if (confirmBtn) {
      confirmBtn.disabled = false;
      confirmBtn.textContent = 'Delete Project';
    }
    if (cancelBtn) cancelBtn.disabled = false;
    if (closeBtn) closeBtn.disabled = false;

    closeAllDropdowns();
    setBackgroundInert(true);
    document.body.style.overflow = 'hidden';
    modal.hidden = false;
    modal.classList.add('open');
    cancelBtn?.focus();
  }

  function setupDeleteModal() {
    const modal = document.getElementById('deleteProjectModal');
    const cancelBtn = document.getElementById('cancelDeleteModalBtn');
    const closeBtn = document.getElementById('closeDeleteModalBtn');
    const confirmBtn = document.getElementById('confirmDeleteProjectBtn');
    const errEl = document.getElementById('deleteModalError');
    if (!modal) return;

    cancelBtn?.addEventListener('click', () => closeDeleteModal(true));
    closeBtn?.addEventListener('click', () => closeDeleteModal(true));
    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeDeleteModal(true);
    });

    modal.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeDeleteModal(true);
        return;
      }
      if (e.key === 'Enter' && e.target !== cancelBtn && e.target !== closeBtn) {
        e.preventDefault();
        return;
      }
      if (e.key === 'Tab') {
        const focusables = [closeBtn, cancelBtn, confirmBtn].filter((el) => el && !el.disabled);
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });

    confirmBtn?.addEventListener('click', async () => {
      if (!modalTargetProject || modalDeleteInFlight) return;
      const target = modalTargetProject;
      modalDeleteInFlight = true;
      stopPolling();
      confirmBtn.disabled = true;
      confirmBtn.textContent = 'Deleting...';
      if (cancelBtn) cancelBtn.disabled = true;
      if (closeBtn) closeBtn.disabled = true;
      if (errEl) {
        errEl.textContent = '';
        errEl.classList.remove('show');
      }

      try {
        await apiJson(`/api/projects/${target.id}`, { method: 'DELETE' });
        modalDeleteInFlight = false;
        closeDeleteModal(false);
        state.activeProjectId = null;
        state.activeScanId = null;
        state.activeResults = null;
        state.scans = [];
        await loadProjects(true);
        showToast(`Deleted project "${target.name}"`);
        const delBtn = document.getElementById('deleteProjectBtn');
        (delBtn && !delBtn.disabled ? delBtn : document.getElementById('toggleNewProjectBtn'))?.focus();
      } catch (err) {
        modalDeleteInFlight = false;
        confirmBtn.disabled = false;
        confirmBtn.textContent = 'Delete Project';
        if (cancelBtn) cancelBtn.disabled = false;
        if (closeBtn) closeBtn.disabled = false;
        if (errEl) {
          errEl.textContent = err.message || 'Failed to delete project.';
          errEl.classList.add('show');
        }
      }
    });
  }

  async function selectProjectById(projectId) {
    stopPolling();
    state.activeProjectId = projectId || null;
    state.historyOffset = 0;
    state.activeScanId = null;
    state.activeResults = null;
    state.selectedNodeRef = null;
    state.searchQuery = '';
    state.compareSourceId = null;
    state.compareTargetId = null;
    state.compareResult = null;
    state.compareError = null;
    renderProjects();
    await loadProjectScans();
  }

  function setupProjectControls() {
    const toggleBtn = document.getElementById('toggleNewProjectBtn');
    const cancelBtn = document.getElementById('cancelNewProjectBtn');
    const formEl = document.getElementById('newProjectForm');
    const deleteBtn = document.getElementById('deleteProjectBtn');

    toggleBtn?.addEventListener('click', () => {
      const isHidden = formEl.style.display === 'none';
      formEl.style.display = isHidden ? 'block' : 'none';
      if (isHidden) document.getElementById('newProjectName')?.focus();
    });

    cancelBtn?.addEventListener('click', () => {
      formEl.style.display = 'none';
      formEl.reset();
    });

    formEl?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const nameInput = document.getElementById('newProjectName');
      const descInput = document.getElementById('newProjectDesc');
      const submitBtn = document.getElementById('createProjectSubmitBtn');

      const name = nameInput.value.trim();
      const description = descInput.value.trim();
      if (!name) {
        showToast('Project name is required');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Creating...';

      try {
        const res = await apiJson('/api/projects', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, description: description || undefined }),
        });

        formEl.reset();
        formEl.style.display = 'none';
        state.activeProjectId = res.project.id;
        state.historyOffset = 0;
        state.activeScanId = null;
        state.activeResults = null;
        state.compareSourceId = null;
        state.compareTargetId = null;
        state.compareResult = null;
        state.compareError = null;
        await loadProjects(false);
        showToast(`Created project "${res.project.name}"`);
      } catch (err) {
        showToast(err.message || 'Failed to create project');
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create Project';
      }
    });

    deleteBtn?.addEventListener('click', () => {
      const project = getActiveProject();
      if (project) openDeleteModal(project);
    });
  }

  async function loadProjects(autoSelectFirst = true) {
    try {
      const data = await apiJson('/api/projects');
      state.projects = Array.isArray(data.projects) ? data.projects : [];

      if (state.activeProjectId && !state.projects.some((p) => p.id === state.activeProjectId)) {
        state.activeProjectId = null;
      }
      if (autoSelectFirst && !state.activeProjectId && state.projects.length > 0) {
        state.activeProjectId = state.projects[0].id;
      }

      if (state.projects.length === 0) {
        const formEl = document.getElementById('newProjectForm');
        if (formEl) formEl.style.display = 'block';
      }

      renderProjects();
      await loadProjectScans();
    } catch (err) {
      if (err.status === 401) {
        window.location.replace('login.html?mode=signin');
        return;
      }
      showToast(err.message || 'Unable to load projects');
    }
  }

  function getActiveProject() {
    return state.projects.find((p) => p.id === state.activeProjectId) || null;
  }

  function renderProjects() {
    const countEl = document.getElementById('projectCount');
    const dropdownWrap = document.getElementById('projectDropdown');
    const stripEl = document.getElementById('projectMetaStrip');
    const deleteBtn = document.getElementById('deleteProjectBtn');

    if (countEl) countEl.textContent = String(state.projects.length);

    if (dropdownWrap) {
      const ddItems = state.projects.map((p) => {
        const statusPart = p.latestScanStatus ? ` · ${p.latestScanStatus.toUpperCase()}` : '';
        const meta = `${p.totalScans} scan${p.totalScans === 1 ? '' : 's'}${statusPart}`;
        return {
          value: p.id,
          label: p.name,
          meta,
          triggerText: `${p.name} (${meta})`,
        };
      });
      bindCustomDropdown(dropdownWrap, {
        items: ddItems,
        value: state.activeProjectId,
        placeholder: 'No projects yet — create one below',
        disabled: ddItems.length === 0,
        onSelect: selectProjectById,
      });
    }

    const active = getActiveProject();
    if (deleteBtn) deleteBtn.disabled = !active;

    if (stripEl) {
      if (!active) {
        stripEl.textContent = 'Create a project above before uploading npm manifests for scanning.';
      } else {
        const desc = active.description ? `${escapeHtml(active.description)} · ` : '';
        const status = active.latestScanStatus ? `Latest: ${active.latestScanStatus.toUpperCase()}` : 'No scans yet';
        stripEl.innerHTML = `${desc}${active.totalScans} total scans · ${escapeHtml(status)}`;
      }
    }
  }

  async function loadProjectScans(offsetOverride = null) {
    stopPolling();
    const project = getActiveProject();

    if (!project) {
      state.scans = [];
      state.completedScans = [];
      state.savedComparisons = [];
      state.historyTotal = 0;
      state.historyOffset = 0;
      state.activeScanId = null;
      state.activeResults = null;
      state.compareResult = null;
      renderHistory();
      renderActiveResult();
      return;
    }

    if (typeof offsetOverride === 'number' && offsetOverride >= 0) {
      state.historyOffset = offsetOverride;
    }

    try {
      const [pageData, allScansData, comparisonsData] = await Promise.all([
        apiJson(`/api/projects/${project.id}/scans?limit=${state.historyLimit}&offset=${state.historyOffset}`),
        apiJson(`/api/projects/${project.id}/scans?limit=100&offset=0`),
        apiJson(`/api/projects/${project.id}/comparisons?limit=20&offset=0`).catch(() => ({ comparisons: [] })),
      ]);

      state.scans = Array.isArray(pageData.scans) ? pageData.scans : [];
      state.historyTotal = Number(pageData.pagination?.total ?? state.scans.length);
      if (state.historyOffset >= state.historyTotal && state.historyTotal > 0) {
        state.historyOffset = Math.max(0, Math.floor((state.historyTotal - 1) / state.historyLimit) * state.historyLimit);
        const retryPage = await apiJson(`/api/projects/${project.id}/scans?limit=${state.historyLimit}&offset=${state.historyOffset}`);
        state.scans = Array.isArray(retryPage.scans) ? retryPage.scans : [];
      }

      const allScans = Array.isArray(allScansData.scans) ? allScansData.scans : [];
      state.completedScans = allScans.filter((s) => s.status === 'completed');
      state.savedComparisons = Array.isArray(comparisonsData.comparisons) ? comparisonsData.comparisons : [];
      syncCompareSelections();

      if (state.activeScanId && !allScans.some((s) => s.id === state.activeScanId)) {
        state.activeScanId = null;
        state.activeResults = null;
      }
      if (!state.activeScanId && state.scans.length > 0) {
        state.activeScanId = state.scans[0].id;
      }

      renderHistory();
      await loadActiveScanDetails();
    } catch (err) {
      showToast(err.message || 'Unable to load scan history');
    }
  }

  function syncCompareSelections() {
    const badgeEl = document.getElementById('tabCompareBadge');
    if (badgeEl) {
      badgeEl.textContent = String(state.completedScans.length);
    }
    const ids = new Set(state.completedScans.map((s) => s.id));
    if (state.compareSourceId && !ids.has(state.compareSourceId)) {
      state.compareSourceId = null;
    }
    if (state.compareTargetId && !ids.has(state.compareTargetId)) {
      state.compareTargetId = null;
    }
    if (state.completedScans.length >= 2) {
      if (!state.compareTargetId) {
        state.compareTargetId = state.completedScans[0].id;
      }
      if (!state.compareSourceId) {
        const alternate = state.completedScans.find((s) => s.id !== state.compareTargetId);
        state.compareSourceId = alternate ? alternate.id : state.completedScans[0].id;
      }
    } else {
      state.compareSourceId = state.completedScans[0]?.id || null;
      state.compareTargetId = null;
    }
  }

  function getActiveScan() {
    return state.scans.find((s) => s.id === state.activeScanId)
      || state.completedScans.find((s) => s.id === state.activeScanId)
      || null;
  }

  async function loadActiveScanDetails() {
    const scan = getActiveScan();
    if (!scan) {
      state.activeResults = null;
      renderActiveResult();
      return;
    }

    if (scan.status === 'pending' || scan.status === 'running') {
      state.activeResults = null;
      renderActiveResult();
      startPolling(scan.id);
      return;
    }

    try {
      const data = await apiJson(`/api/scans/${scan.id}/results`);
      const idx = state.scans.findIndex((s) => s.id === scan.id);
      if (idx !== -1 && data.scan) {
        state.scans[idx] = data.scan;
      }
      state.activeResults = data.results || null;
      renderHistory();
      renderActiveResult();
    } catch (err) {
      state.activeResults = null;
      renderActiveResult();
      showToast(err.message || 'Failed to load scan results');
    }
  }

  let uploadReturnFocusEl = null;

  function formatByteSize(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function setUploadModalAlert(type, message) {
    const errEl = document.getElementById('uploadModalError');
    const okEl = document.getElementById('uploadModalSuccess');
    if (errEl) {
      errEl.textContent = type === 'error' && message ? message : '';
      errEl.classList.toggle('show', type === 'error' && Boolean(message));
    }
    if (okEl) {
      okEl.textContent = type === 'success' && message ? message : '';
      okEl.classList.toggle('show', type === 'success' && Boolean(message));
    }
  }

  function updateUploadProgressUi({ active = false, mode = '', pct = 0, label = 'Ready' }) {
    const box = document.getElementById('uploadProgressBox');
    const fill = document.getElementById('uploadProgressFill');
    const pctEl = document.getElementById('uploadProgressPct');
    const lblEl = document.getElementById('uploadProgressLabel');
    if (!box) return;
    box.className = `upload-progress-box${active ? ' active' : ''}${mode ? ` ${mode}` : ''}`;
    if (fill) fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
    if (pctEl) pctEl.textContent = `${Math.round(Math.max(0, Math.min(100, pct)))}%`;
    if (lblEl) lblEl.textContent = label;
  }

  function openUploadModal() {
    if (!ensureActiveProjectSelected()) return;
    const modal = document.getElementById('uploadModal');
    const projLabel = document.getElementById('uploadModalProjectLabel');
    const cancelBtn = document.getElementById('cancelUploadModalBtn');
    const project = getActiveProject();
    if (!modal || !project) return;

    uploadReturnFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (projLabel) projLabel.textContent = `PROJECT · ${project.name.toUpperCase()}`;

    state.uploadInFlight = false;
    state.uploadSuccess = false;
    state.uploadSkippedCount = 0;
    if (cancelBtn) cancelBtn.textContent = 'Cancel';
    setUploadModalAlert('', '');
    updateUploadProgressUi({ active: false });
    renderUploadModalState();

    closeAllDropdowns();
    setBackgroundInert(true);
    document.body.style.overflow = 'hidden';
    modal.hidden = false;
    modal.classList.add('open');
    document.getElementById('pickFilesBtn')?.focus();
  }

  function closeUploadModal(restoreFocus = true) {
    if (state.uploadInFlight) {
      setUploadModalAlert('error', 'Upload is currently streaming to the server. Please wait for transfer completion.');
      return;
    }
    const modal = document.getElementById('uploadModal');
    if (!modal || modal.hidden) return;
    modal.classList.remove('open');
    modal.hidden = true;
    setBackgroundInert(false);
    document.body.style.overflow = '';
    if (state.uploadSuccess) {
      state.uploadItems = [];
      state.uploadSuccess = false;
    }
    if (restoreFocus) {
      (uploadReturnFocusEl || document.getElementById('openUploadModalBtn'))?.focus();
    }
    uploadReturnFocusEl = null;
  }

  function validateUploadItemPath(relPath, fileSize) {
    const normalized = String(relPath || '').replace(/\\/g, '/').trim();
    const maxBytes = state.uploadLimits.maxUploadSizeMb * 1024 * 1024;
    if (!normalized) {
      return { valid: false, reason: 'Empty file path' };
    }
    const segments = normalized.split('/');
    if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
      return { valid: false, reason: 'Invalid traversing path' };
    }
    if (segments.slice(0, -1).some((seg) => IGNORED_PATH_SEGMENTS.has(seg.toLowerCase()))) {
      return { valid: false, reason: 'Excluded directory path' };
    }
    const baseName = segments[segments.length - 1].toLowerCase();
    if (FORBIDDEN_FILE_PATTERNS.some((re) => re.test(baseName))) {
      return { valid: false, reason: 'Sensitive or forbidden file' };
    }
    if (!ALLOWED_FILENAMES.has(baseName)) {
      return { valid: false, reason: 'Unsupported file type' };
    }
    if (fileSize > maxBytes) {
      return { valid: false, reason: `Exceeds ${state.uploadLimits.maxUploadSizeMb} MB limit` };
    }
    return { valid: true, reason: 'Ready' };
  }

  function stageFilesIntoUploadModal(rawFiles, isDirectoryUpload) {
    if (!Array.isArray(rawFiles) || rawFiles.length === 0) return;

    const rawEntries = rawFiles.map((file) => ({
      file,
      rel: (file._relPath || file.webkitRelativePath || file.name || '').replace(/\\/g, '/'),
    }));

    let stripRootPrefix = false;
    if (isDirectoryUpload && rawEntries.length > 0) {
      const topDirs = new Set(rawEntries.map((item) => item.rel.split('/')[0]).filter(Boolean));
      if (topDirs.size === 1 && rawEntries.every((item) => item.rel.includes('/'))) {
        stripRootPrefix = true;
      }
    }

    let skippedNonManifests = 0;
    const nextByPath = new Map(state.uploadItems.map((it) => [it.relativePath.toLowerCase(), it]));

    for (const entry of rawEntries) {
      const rel = (stripRootPrefix ? entry.rel.split('/').slice(1).join('/') : entry.rel).trim();
      if (!rel) continue;

      const segments = rel.split('/');
      const hasIgnoredDir = segments.slice(0, -1).some((seg) => IGNORED_PATH_SEGMENTS.has(seg.toLowerCase()));
      const baseName = segments[segments.length - 1].toLowerCase();

      if (isDirectoryUpload) {
        if (hasIgnoredDir || FORBIDDEN_FILE_PATTERNS.some((re) => re.test(baseName)) || !ALLOWED_FILENAMES.has(baseName)) {
          skippedNonManifests++;
          continue;
        }
      }

      const check = validateUploadItemPath(rel, entry.file.size || 0);
      nextByPath.set(rel.toLowerCase(), {
        relativePath: rel,
        file: entry.file,
        size: entry.file.size || 0,
        valid: check.valid,
        reason: check.reason,
      });
    }

    state.uploadSuccess = false;
    state.uploadSkippedCount += skippedNonManifests;
    state.uploadItems = Array.from(nextByPath.values());
    updateUploadProgressUi({ active: false });
    renderUploadModalState();
  }

  function renderUploadModalState() {
    const listEl = document.getElementById('uploadFileList');
    const countEl = document.getElementById('uploadSelectedCountLabel');
    const clearBtn = document.getElementById('clearUploadFilesBtn');
    const startBtn = document.getElementById('startUploadBtn');
    const browseFilesBtn = document.getElementById('pickFilesBtn');
    const browseFolderBtn = document.getElementById('pickFolderBtn');
    const cancelBtn = document.getElementById('cancelUploadModalBtn');

    if (browseFilesBtn) browseFilesBtn.disabled = state.uploadInFlight;
    if (browseFolderBtn) browseFolderBtn.disabled = state.uploadInFlight;
    if (clearBtn) clearBtn.disabled = state.uploadInFlight || state.uploadItems.length === 0;
    if (cancelBtn && !state.uploadInFlight && !state.uploadSuccess) {
      cancelBtn.textContent = 'Cancel';
    }

    const totalBytes = state.uploadItems.reduce((sum, it) => sum + (it.size || 0), 0);
    const maxBytes = state.uploadLimits.maxUploadSizeMb * 1024 * 1024;
    const maxFiles = state.uploadLimits.maxUploadFiles;

    if (countEl) {
      const sizeStr = state.uploadItems.length > 0 ? ` · ${formatByteSize(totalBytes)}` : '';
      countEl.textContent = `Selected Files (${state.uploadItems.length})${sizeStr}`;
    }

    if (!listEl) return;

    if (state.uploadItems.length === 0) {
      const skipMsg = state.uploadSkippedCount > 0
        ? ` (${state.uploadSkippedCount} non-manifest file(s) excluded automatically)`
        : '';
      listEl.innerHTML = `
        <div class="upload-file-empty">
          No npm manifests selected yet${escapeHtml(skipMsg)}. Drag &amp; drop files above or click Browse Files.
        </div>
      `;
      if (state.uploadSkippedCount > 0 && !state.uploadSuccess) {
        setUploadModalAlert('error', 'No npm manifest/lockfile files (package.json, package-lock.json) were found in the selected folder.');
      } else if (!state.uploadSuccess) {
        setUploadModalAlert('', '');
      }
      if (startBtn) startBtn.disabled = true;
      return;
    }

    const invalidItems = state.uploadItems.filter((it) => !it.valid);
    let validationError = '';
    if (invalidItems.length > 0) {
      validationError = `${invalidItems.length} file(s) failed validation (${invalidItems.map((i) => i.relativePath).slice(0, 3).join(', ')}). Remove invalid files to continue.`;
    } else if (state.uploadItems.length > maxFiles) {
      validationError = `Selected file count (${state.uploadItems.length}) exceeds server maximum of ${maxFiles} files.`;
    } else if (totalBytes > maxBytes) {
      validationError = `Total selected size (${formatByteSize(totalBytes)}) exceeds limit of ${state.uploadLimits.maxUploadSizeMb} MB.`;
    }

    if (!state.uploadInFlight && !state.uploadSuccess) {
      setUploadModalAlert(validationError ? 'error' : '', validationError);
    }

    if (startBtn) {
      startBtn.disabled = state.uploadInFlight || state.uploadSuccess || Boolean(validationError);
      startBtn.textContent = state.uploadInFlight
        ? 'Uploading...'
        : (state.uploadSuccess ? 'Scan Queued' : 'Start SBOM Scan →');
    }

    listEl.innerHTML = state.uploadItems.map((item, idx) => `
      <div class="upload-file-row ${item.valid ? '' : 'invalid'}" data-file-idx="${idx}">
        <div class="upload-file-info">
          <div class="upload-file-name" title="${escapeAttr(item.relativePath)}">${escapeHtml(item.relativePath)}</div>
          <div class="upload-file-meta">${formatByteSize(item.size)}${item.valid ? '' : ` · ${escapeHtml(item.reason)}`}</div>
        </div>
        <div class="upload-file-controls">
          <span class="pill ${item.valid ? 'pill-clean' : 'pill-crit'}">${item.valid ? 'READY' : 'REJECTED'}</span>
          <button type="button" class="upload-file-remove" data-remove-file-idx="${idx}" aria-label="Remove ${escapeAttr(item.relativePath)}" ${state.uploadInFlight ? 'disabled' : ''}>✕</button>
        </div>
      </div>
    `).join('');
  }

  function uploadFormDataWithProgress(url, formData, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', resolveApiUrl(url), true);
      xhr.withCredentials = true;

      if (xhr.upload && typeof onProgress === 'function') {
        xhr.upload.addEventListener('progress', (e) => {
          if (e.lengthComputable && e.total > 0) {
            onProgress(Math.round((e.loaded / e.total) * 100), e.loaded, e.total);
          } else {
            onProgress(50, e.loaded || 0, e.total || 0);
          }
        });
      }

      xhr.addEventListener('load', () => {
        let data = {};
        try {
          data = xhr.responseText ? JSON.parse(xhr.responseText) : {};
        } catch {
          data = {};
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          const err = new Error(data.error || `Upload failed (${xhr.status})`);
          err.status = xhr.status;
          err.code = data.code;
          reject(err);
        }
      });

      xhr.addEventListener('error', () => {
        reject(new Error('Network error occurred while uploading project files.'));
      });

      xhr.addEventListener('abort', () => {
        reject(new Error('Upload was cancelled before completion.'));
      });

      xhr.send(formData);
    });
  }

  async function collectDroppedDataTransferFiles(dataTransfer) {
    const items = Array.from(dataTransfer?.items || []);
    const collected = [];
    let droppedDirectory = false;

    async function readAllDirectoryEntries(reader) {
      const all = [];
      while (true) {
        const batch = await new Promise((resolve, reject) => {
          reader.readEntries(resolve, reject);
        });
        if (!batch || batch.length === 0) break;
        all.push(...batch);
      }
      return all;
    }

    async function walkEntry(entry, pathPrefix) {
      if (!entry) return;
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        Object.defineProperty(file, '_relPath', { value: pathPrefix + file.name });
        collected.push(file);
      } else if (entry.isDirectory) {
        if (IGNORED_PATH_SEGMENTS.has(entry.name.toLowerCase())) return;
        const reader = entry.createReader();
        const entries = await readAllDirectoryEntries(reader);
        for (const child of entries) {
          await walkEntry(child, `${pathPrefix}${entry.name}/`);
        }
      }
    }

    const entries = items
      .map((it) => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null))
      .filter(Boolean);

    if (entries.length > 0) {
      for (const entry of entries) {
        if (entry.isDirectory) droppedDirectory = true;
        await walkEntry(entry, '');
      }
    }
    if (collected.length === 0) {
      collected.push(...Array.from(dataTransfer?.files || []));
    }

    return { collected, droppedDirectory };
  }

  function setupUploadModal() {
    const modal = document.getElementById('uploadModal');
    const modalDropzone = document.getElementById('modalDropzone');
    const closeBtn = document.getElementById('closeUploadModalBtn');
    const cancelBtn = document.getElementById('cancelUploadModalBtn');
    const clearBtn = document.getElementById('clearUploadFilesBtn');
    const startBtn = document.getElementById('startUploadBtn');
    const listEl = document.getElementById('uploadFileList');
    const folderInput = document.getElementById('folderInput');
    const filesInput = document.getElementById('filesInput');
    if (!modal) return;

    closeBtn?.addEventListener('click', () => closeUploadModal(true));
    cancelBtn?.addEventListener('click', () => closeUploadModal(true));
    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeUploadModal(true);
    });

    modal.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeUploadModal(true);
        return;
      }
      trapTabInContainer(modal, e);
    });

    document.getElementById('pickFolderBtn')?.addEventListener('click', () => {
      if (!ensureActiveProjectSelected() || state.uploadInFlight) return;
      folderInput?.click();
    });
    document.getElementById('pickFilesBtn')?.addEventListener('click', () => {
      if (!ensureActiveProjectSelected() || state.uploadInFlight) return;
      filesInput?.click();
    });

    folderInput?.addEventListener('change', (e) => {
      const files = Array.from(e.target.files || []);
      if (files.length > 0) stageFilesIntoUploadModal(files, true);
      folderInput.value = '';
    });

    filesInput?.addEventListener('change', (e) => {
      const files = Array.from(e.target.files || []);
      if (files.length > 0) stageFilesIntoUploadModal(files, false);
      filesInput.value = '';
    });

    clearBtn?.addEventListener('click', () => {
      if (state.uploadInFlight) return;
      state.uploadItems = [];
      state.uploadSkippedCount = 0;
      state.uploadSuccess = false;
      setUploadModalAlert('', '');
      updateUploadProgressUi({ active: false });
      renderUploadModalState();
    });

    listEl?.addEventListener('click', (e) => {
      const btn = e.target.closest?.('[data-remove-file-idx]');
      if (!btn || state.uploadInFlight) return;
      const idx = Number(btn.dataset.removeFileIdx);
      if (!Number.isInteger(idx) || idx < 0 || idx >= state.uploadItems.length) return;
      state.uploadItems.splice(idx, 1);
      state.uploadSuccess = false;
      updateUploadProgressUi({ active: false });
      renderUploadModalState();
    });

    if (modalDropzone) {
      modalDropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        if (!state.uploadInFlight) modalDropzone.classList.add('drag-active');
      });
      modalDropzone.addEventListener('dragleave', () => modalDropzone.classList.remove('drag-active'));
      modalDropzone.addEventListener('drop', async (e) => {
        e.preventDefault();
        modalDropzone.classList.remove('drag-active');
        if (state.uploadInFlight) return;
        const { collected, droppedDirectory } = await collectDroppedDataTransferFiles(e.dataTransfer);
        if (collected.length > 0) stageFilesIntoUploadModal(collected, droppedDirectory);
      });
    }

    startBtn?.addEventListener('click', async () => {
      await executeStagedUpload();
    });
  }

  function setupUploadControls() {
    const dropzone = document.getElementById('scanDropzone');
    const openBtn = document.getElementById('openUploadModalBtn');

    openBtn?.addEventListener('click', () => {
      openUploadModal();
    });

    if (dropzone) {
      dropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropzone.classList.add('drag-active');
      });
      dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag-active'));
      dropzone.addEventListener('drop', async (e) => {
        e.preventDefault();
        dropzone.classList.remove('drag-active');
        if (!ensureActiveProjectSelected()) return;
        const { collected, droppedDirectory } = await collectDroppedDataTransferFiles(e.dataTransfer);
        openUploadModal();
        if (collected.length > 0) {
          stageFilesIntoUploadModal(collected, droppedDirectory);
        }
      });
    }

    document.getElementById('refreshHistoryBtn')?.addEventListener('click', async () => {
      await loadProjects(false);
      showToast('Refreshed project scans');
    });

    document.getElementById('historyPrevBtn')?.addEventListener('click', async () => {
      if (state.historyOffset <= 0) return;
      await loadProjectScans(Math.max(0, state.historyOffset - state.historyLimit));
    });

    document.getElementById('historyNextBtn')?.addEventListener('click', async () => {
      if (state.historyOffset + state.historyLimit >= state.historyTotal) return;
      await loadProjectScans(state.historyOffset + state.historyLimit);
    });

    document.getElementById('copyBomBtn')?.addEventListener('click', () => {
      const sbom = state.activeResults?.sbom;
      if (!sbom) return;
      copyText(JSON.stringify(sbom, null, 2), 'CycloneDX 1.7 JSON');
    });

    document.getElementById('downloadBomBtn')?.addEventListener('click', () => {
      const scan = getActiveScan();
      if (scan) downloadScanArtifact(scan, 'sbom');
    });

    document.getElementById('downloadVulnsBtn')?.addEventListener('click', () => {
      const scan = getActiveScan();
      if (scan) downloadScanArtifact(scan, 'vulnerabilities');
    });

    document.getElementById('downloadAnomsBtn')?.addEventListener('click', () => {
      const scan = getActiveScan();
      if (scan) downloadScanArtifact(scan, 'anomalies');
    });

    document.getElementById('downloadReportBtn')?.addEventListener('click', () => {
      const scan = getActiveScan();
      if (scan) downloadScanArtifact(scan, 'report');
    });
  }

  function ensureActiveProjectSelected() {
    if (getActiveProject()) return true;
    const formEl = document.getElementById('newProjectForm');
    if (formEl) formEl.style.display = 'block';
    document.getElementById('newProjectName')?.focus();
    showToast('Create or select a project first before scanning');
    return false;
  }

  function setupResultTabs() {
    document.querySelectorAll('#resultTabs .preview-tab[data-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTab = btn.dataset.tab;
        document.querySelectorAll('#resultTabs .preview-tab').forEach((b) => {
          b.classList.toggle('active', b.dataset.tab === state.activeTab);
        });
        renderActiveResultStage();
      });
    });
  }

  function setProgressStep(stepId, status) {
    const el = document.getElementById(stepId);
    if (!el) return;
    el.className = 'scan-step-row ' + (status === 'done' ? 'done' : status === 'running' ? 'running' : '');
    const right = el.querySelector('span:last-child');
    if (right) right.textContent = status === 'done' ? 'OK' : status === 'running' ? '...' : '—';
  }

  async function executeStagedUpload() {
    const project = getActiveProject();
    if (!project) {
      ensureActiveProjectSelected();
      return;
    }

    if (state.uploadInFlight || state.uploadItems.length === 0 || state.uploadItems.some((it) => !it.valid)) {
      return;
    }

    const uploadEntries = state.uploadItems.slice();
    stopPolling();

    state.uploadInFlight = true;
    state.uploadSuccess = false;
    setUploadModalAlert('', '');
    updateUploadProgressUi({
      active: true,
      pct: 5,
      label: `Uploading ${uploadEntries.length} file(s)...`,
    });
    renderUploadModalState();

    const progressEl = document.getElementById('scanProgress');
    progressEl?.classList.add('active');
    ['stepUpload', 'stepQueue', 'stepEngine', 'stepDone'].forEach((id) => setProgressStep(id, ''));
    setProgressStep('stepUpload', 'running');

    try {
      const formData = new FormData();
      for (const entry of uploadEntries) {
        formData.append('files', entry.file, entry.relativePath);
        formData.append('paths', entry.relativePath);
      }

      const data = await uploadFormDataWithProgress(
        `/api/projects/${project.id}/scans`,
        formData,
        (pct) => {
          updateUploadProgressUi({
            active: true,
            pct,
            label: pct >= 100
              ? 'Verifying upload & queuing scan job...'
              : `Uploading ${uploadEntries.length} file(s)...`,
          });
        }
      );

      state.uploadInFlight = false;
      state.uploadSuccess = true;
      updateUploadProgressUi({
        active: true,
        mode: 'success',
        pct: 100,
        label: 'Upload complete — scan queued in PostgreSQL',
      });
      setUploadModalAlert('success', `Uploaded ${uploadEntries.length} file(s) and queued scan cleanly. Click Close to return to results.`);
      const cancelBtn = document.getElementById('cancelUploadModalBtn');
      if (cancelBtn) cancelBtn.textContent = 'Close';
      renderUploadModalState();

      setProgressStep('stepUpload', 'done');
      setProgressStep('stepQueue', 'done');
      setProgressStep('stepEngine', 'running');

      const createdScan = data.scan;
      state.scans.unshift(createdScan);
      state.activeScanId = createdScan.id;
      state.activeResults = null;
      state.selectedNodeRef = null;
      state.searchQuery = '';
      if (state.activeTab === 'compare') {
        state.activeTab = 'overview';
        document.querySelectorAll('#resultTabs .preview-tab').forEach((b) => {
          b.classList.toggle('active', b.dataset.tab === 'overview');
        });
      }

      renderHistory();
      renderActiveResult();
      startPolling(createdScan.id);
      showToast(`Scan queued for "${project.name}" (${uploadEntries.length} file(s))`);
    } catch (err) {
      state.uploadInFlight = false;
      state.uploadSuccess = false;
      progressEl?.classList.remove('active');
      updateUploadProgressUi({
        active: true,
        mode: 'failed',
        pct: 100,
        label: err.message || 'Upload failed',
      });
      setUploadModalAlert('error', err.message || 'Upload failed. Please verify the selected files and try again.');
      renderUploadModalState();
      showToast(`Upload failed: ${err.message}`);
    }
  }

  function stopPolling() {
    if (state.pollTimer) {
      window.clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function startPolling(scanId) {
    stopPolling();

    const tick = async () => {
      try {
        const res = await apiJson(`/api/scans/${scanId}/status`);
        const updated = res.scan;
        const idx = state.scans.findIndex((s) => s.id === scanId);
        if (idx !== -1) {
          state.scans[idx] = updated;
        }

        if (updated.status === 'running') {
          setProgressStep('stepEngine', 'running');
        }

        renderHistory();

        if (updated.status === 'completed' || updated.status === 'failed') {
          stopPolling();
          setProgressStep('stepEngine', 'done');
          setProgressStep('stepDone', updated.status === 'completed' ? 'done' : '');
          await loadProjects(false);

          if (state.activeScanId === scanId) {
            await loadActiveScanDetails();
            if (updated.status === 'completed') {
              showToast(`Scan completed: ${updated.componentCount} components, ${updated.vulnerabilityCount} findings`);
            } else {
              showToast(`Scan failed: ${updated.errorMessage || 'Check scan details'}`);
            }
          }
          return;
        }

        if (state.activeScanId === scanId) {
          renderActiveResult();
        }
        state.pollTimer = window.setTimeout(tick, 500);
      } catch {
        stopPolling();
      }
    };

    state.pollTimer = window.setTimeout(tick, 350);
  }

  function formatScanTime(iso) {
    if (!iso) return '—';
    try {
      const d = new Date(iso);
      return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return iso;
    }
  }

  function statusPillClass(status) {
    if (status === 'completed') return 'pill-clean';
    if (status === 'failed') return 'pill-crit';
    if (status === 'running') return 'pill-med';
    return 'pill-high';
  }

  function renderHistory() {
    const listEl = document.getElementById('historyList');
    const countEl = document.getElementById('historyCount');
    const pagerEl = document.getElementById('historyPagination');
    const prevBtn = document.getElementById('historyPrevBtn');
    const nextBtn = document.getElementById('historyNextBtn');
    const pageInfoEl = document.getElementById('historyPageInfo');

    if (countEl) countEl.textContent = String(state.historyTotal || state.scans.length);
    if (!listEl) return;

    if (!getActiveProject()) {
      if (pagerEl) pagerEl.style.display = 'none';
      listEl.innerHTML = `
        <div class="paper-card-inset" style="text-align:center; padding:22px 14px; font-size:12.5px; color:var(--ink-mute);">
          Select or create a project above to inspect scan history.
        </div>
      `;
      return;
    }

    if (state.scans.length === 0) {
      if (pagerEl) pagerEl.style.display = 'none';
      listEl.innerHTML = `
        <div class="paper-card-inset" style="text-align:center; padding:22px 14px; font-size:12.5px; color:var(--ink-mute);">
          No scans recorded for this project yet. Upload <code>package.json</code> + <code>package-lock.json</code> above.
        </div>
      `;
      return;
    }

    listEl.innerHTML = state.scans
      .map((item) => {
        const isActive = item.id === state.activeScanId;
        const isIncompleteOsv = item.status === 'completed' && Boolean(item.errorMessage);
        let badgeText = item.status.toUpperCase();
        let badgeClass = statusPillClass(item.status);

        if (item.status === 'completed') {
          if (isIncompleteOsv) {
            badgeText = item.vulnerabilityCount > 0
              ? `${item.vulnerabilityCount} CVE · INCOMPLETE OSV`
              : 'INCOMPLETE OSV';
            badgeClass = item.vulnerabilityCount > 0 ? 'pill-crit' : 'pill-high';
          } else if (item.vulnerabilityCount > 0) {
            badgeText = `${item.vulnerabilityCount} CVE`;
            badgeClass = 'pill-crit';
          } else {
            badgeText = 'COMPLETED';
            badgeClass = 'pill-clean';
          }
        }

        const errHint = (item.status === 'failed' || isIncompleteOsv) && item.errorMessage
          ? `<div class="history-err">${escapeHtml(item.errorMessage)}</div>`
          : '';

        return `
          <article class="history-item ${isActive ? 'active' : ''}" tabindex="0" role="button" aria-pressed="${isActive ? 'true' : 'false'}" data-scan-id="${escapeAttr(item.id)}" onclick="window.selectHistoryScan('${escapeAttr(item.id)}')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();window.selectHistoryScan('${escapeAttr(item.id)}');}">
            <div class="history-top">
              <span class="history-name">${escapeHtml(item.id.slice(0, 8))} · ${item.componentCount} pkgs</span>
              <span class="pill ${badgeClass}">${escapeHtml(badgeText)}</span>
            </div>
            <div class="history-meta">
              <span>${item.vulnerabilityCount} vulns · ${item.anomalyCount} anom</span>
              <span>${formatScanTime(item.createdAt)}</span>
            </div>
            ${errHint}
          </article>
        `;
      })
      .join('');

    if (pagerEl) {
      if (state.historyTotal > state.historyLimit) {
        pagerEl.style.display = 'flex';
        const totalPages = Math.max(1, Math.ceil(state.historyTotal / state.historyLimit));
        const currentPage = Math.floor(state.historyOffset / state.historyLimit) + 1;
        if (pageInfoEl) pageInfoEl.textContent = `Page ${currentPage}/${totalPages} (${state.historyTotal})`;
        if (prevBtn) prevBtn.disabled = state.historyOffset <= 0;
        if (nextBtn) nextBtn.disabled = state.historyOffset + state.historyLimit >= state.historyTotal;
      } else {
        pagerEl.style.display = 'none';
      }
    }
  }

  window.selectHistoryScan = async function (scanId) {
    stopPolling();
    state.activeScanId = scanId;
    state.selectedNodeRef = null;
    state.searchQuery = '';
    if (state.activeTab === 'compare') {
      state.activeTab = 'overview';
      document.querySelectorAll('#resultTabs .preview-tab').forEach((b) => {
        b.classList.toggle('active', b.dataset.tab === 'overview');
      });
    }
    renderHistory();
    await loadActiveScanDetails();
  };

  window.downloadScanBomById = function () {
    const scan = getActiveScan();
    if (scan) downloadScanArtifact(scan, 'sbom');
  };

  function classifyFindingSeverity(severity) {
    if (!severity) return { level: 'UNKNOWN', score: 'N/A', pill: 'pill-low', itemClass: '' };
    const rawScore = severity.score;
    const scoreNum = parseFloat(rawScore);
    const str = String(rawScore ?? '').toUpperCase();

    if (str.includes('CRITICAL') || scoreNum >= 9.0) {
      return { level: 'CRITICAL', score: String(rawScore), pill: 'pill-crit', itemClass: 'critical' };
    }
    if (str.includes('HIGH') || scoreNum >= 7.0) {
      return { level: 'HIGH', score: String(rawScore), pill: 'pill-high', itemClass: 'high' };
    }
    if (str.includes('MODERATE') || str.includes('MEDIUM') || scoreNum >= 4.0) {
      return { level: 'MEDIUM', score: String(rawScore), pill: 'pill-med', itemClass: 'medium' };
    }
    if (str.includes('LOW') || (scoreNum > 0 && scoreNum < 4.0)) {
      return { level: 'LOW', score: String(rawScore), pill: 'pill-low', itemClass: 'medium' };
    }
    return { level: severity.type || 'UNKNOWN', score: String(rawScore || 'N/A'), pill: 'pill-low', itemClass: '' };
  }

  function formatAffectedRanges(affectedRanges) {
    if (!Array.isArray(affectedRanges) || affectedRanges.length === 0) return 'See OSV advisory';
    return affectedRanges
      .map((r) => {
        const ev = (r.events || []).map((e) => Object.entries(e).map(([k, v]) => `${k}:${v}`).join(' ')).join(', ');
        return `${r.type || 'SEMVER'}: ${ev}`;
      })
      .join(' | ');
  }

  function deriveComponentsView(results) {
    const sbom = results?.sbom;
    const report = results?.report;
    const findings = results?.vulnerabilities?.findings || [];
    if (!sbom || !Array.isArray(sbom.components)) return [];

    const rootRef = sbom.metadata?.component?.['bom-ref'] || '';
    const depsList = Array.isArray(sbom.dependencies) ? sbom.dependencies : [];
    const rootDepEntry = depsList.find((d) => d.ref === rootRef);
    const directRefs = new Set(rootDepEntry?.dependsOn || []);

    const vulnCountByPkg = new Map();
    for (const f of findings) {
      const k = `${f.packageName}@${f.installedVersion}`;
      vulnCountByPkg.set(k, (vulnCountByPkg.get(k) || 0) + 1);
    }

    return sbom.components.map((comp) => {
      const bomRef = comp['bom-ref'] || comp.purl || `${comp.name}@${comp.version}`;
      const isDirect = directRefs.has(bomRef);
      const isWorkspace = !Array.isArray(comp.externalReferences) && (!comp.hashes || comp.hashes.length === 0) && Boolean(report?.components?.workspace);
      const dependencyType = isDirect ? 'direct' : isWorkspace ? 'workspace' : 'transitive';
      const vCount = vulnCountByPkg.get(`${comp.name}@${comp.version}`) || 0;

      return {
        name: comp.name || 'unknown',
        version: comp.version || '0.0.0',
        purl: comp.purl || '',
        bomRef,
        dependencyType,
        hashes: comp.hashes || [],
        vulnerabilitiesCount: vCount,
      };
    });
  }

  function renderActiveResult() {
    const project = getActiveProject();
    const scan = getActiveScan();
    const titleEl = document.getElementById('resTitle');
    const subEl = document.getElementById('resSubtitle');
    const eyeEl = document.getElementById('resEyebrow');
    const copyBtn = document.getElementById('copyBomBtn');
    const dlBomBtn = document.getElementById('downloadBomBtn');
    const dlVulnsBtn = document.getElementById('downloadVulnsBtn');
    const dlAnomsBtn = document.getElementById('downloadAnomsBtn');
    const dlReportBtn = document.getElementById('downloadReportBtn');

    const hasBom = Boolean(state.activeResults?.sbom);
    const hasVulns = Boolean(state.activeResults?.vulnerabilities);
    const hasAnoms = Boolean(state.activeResults?.anomalies);
    const hasReport = Boolean(state.activeResults?.report);

    if (copyBtn) copyBtn.disabled = !hasBom;
    if (dlBomBtn) dlBomBtn.disabled = !hasBom;
    if (dlVulnsBtn) dlVulnsBtn.disabled = !hasVulns;
    if (dlAnomsBtn) dlAnomsBtn.disabled = !hasAnoms;
    if (dlReportBtn) dlReportBtn.disabled = !hasReport;

    if (!project || (!scan && state.activeTab !== 'compare')) {
      if (eyeEl) eyeEl.textContent = 'NO SCAN SELECTED';
      if (titleEl) titleEl.innerHTML = 'Upload an npm project <span class="brush-underline">to scan</span>';
      if (subEl) subEl.textContent = 'Create/select a project on the left rail and upload package.json + package-lock.json to run the SBOM engine.';
      document.getElementById('tabCompCount').textContent = '0';
      document.getElementById('tabVulnCount').textContent = '0';
      document.getElementById('tabAnomCount').textContent = '0';
      document.getElementById('resultStage').innerHTML = `
        <div class="paper-card" style="padding:48px; text-align:center;">
          <span class="hanko-seal" style="margin:0 auto 12px;">掃</span>
          <h3 style="margin:0 0 8px; font-family:var(--serif); font-size:28px;">Ready for Real SBOM Analysis</h3>
          <p style="margin:0 auto 16px; max-width:460px; font-size:13.5px; color:var(--ink-soft);">
            Select or create a PostgreSQL-backed project, then drop a project folder containing <code>package.json</code> and <code>package-lock.json</code> (v2 or v3).
          </p>
        </div>
      `;
      return;
    }

    if (!scan) {
      if (state.activeTab === 'compare') {
        if (eyeEl) eyeEl.textContent = 'SBOM COMPARISON';
        if (titleEl) titleEl.innerHTML = `${escapeHtml(project.name)} <span class="brush-underline">Compare</span>`;
        if (subEl) subEl.textContent = 'Compare dependency inventories across completed scans in this project.';
        renderCompareTab(document.getElementById('resultStage'));
      }
      return;
    }

    const report = state.activeResults?.report;
    const projMeta = report?.project;
    const dispName = projMeta?.name && projMeta.name !== 'unknown' ? projMeta.name : project.name;
    const dispVer = projMeta?.version && projMeta.version !== '0.0.0' ? ` v${projMeta.version}` : '';

    if (eyeEl) eyeEl.textContent = `${scan.status.toUpperCase()} · ${formatScanTime(scan.createdAt)} · SCAN ${scan.id.slice(0, 8)}`;
    if (titleEl) titleEl.innerHTML = `${escapeHtml(dispName)} <span class="brush-underline">${escapeHtml(dispVer || scan.status.toUpperCase())}</span>`;

    if (scan.status === 'pending' || scan.status === 'running') {
      if (subEl) subEl.textContent = `Scan is currently ${scan.status}... Polling backend status.`;
    } else if (scan.status === 'failed') {
      if (subEl) subEl.textContent = scan.errorMessage || 'Scan failed to generate a valid CycloneDX 1.7 SBOM.';
    } else {
      const validationOk = report?.validation?.valid ? 'VALID' : 'UNVERIFIED';
      const vulnStatus = state.activeResults?.vulnerabilities?.status?.toUpperCase() || 'SKIPPED';
      if (subEl) subEl.textContent = `CycloneDX 1.7: ${validationOk} · OSV check: ${vulnStatus} · ${scan.componentCount} packages · ${scan.vulnerabilityCount} findings.`;
    }

    document.getElementById('tabCompCount').textContent = String(scan.componentCount);
    document.getElementById('tabVulnCount').textContent = String(scan.vulnerabilityCount);
    document.getElementById('tabAnomCount').textContent = String(scan.anomalyCount);

    renderActiveResultStage();
  }

  function renderActiveResultStage() {
    const scan = getActiveScan();
    const stage = document.getElementById('resultStage');
    if (!stage) return;

    if (state.activeTab === 'compare') {
      renderCompareTab(stage);
      return;
    }

    if (!scan) return;

    if (scan.status === 'pending' || scan.status === 'running') {
      stage.innerHTML = `
        <div class="paper-card" style="padding:44px; text-align:center;">
          <span class="hanko-seal" style="margin:0 auto 12px; background:var(--cobalt);">動</span>
          <h3 style="margin:0 0 8px; font-family:var(--serif); font-size:28px;">
            Scan ${scan.status === 'pending' ? 'Queued' : 'Running'} on Server
          </h3>
          <p style="margin:0 auto; max-width:460px; font-size:13.5px; color:var(--ink-soft);">
            Executing dependency resolution, CycloneDX 1.7 generation, structural validation, OSV.dev advisory queries, and anomaly detection...
          </p>
        </div>
      `;
      return;
    }

    const results = state.activeResults || {};
    const report = results.report || null;

    if (scan.status === 'failed') {
      const errorsList = Array.isArray(report?.errors) ? report.errors : [];
      stage.innerHTML = `
        <div class="advisory-card" style="margin-bottom:16px;">
          <div class="advisory-head">
            <div class="advisory-ids">
              <span class="pill pill-crit">SCAN FAILED</span>
              <span style="font-family:var(--mono); font-size:12px;">${escapeHtml(scan.id)}</span>
            </div>
          </div>
          <h3 class="advisory-title">Unable to generate a validated CycloneDX 1.7 SBOM</h3>
          <p class="advisory-desc">${escapeHtml(scan.errorMessage || 'Project scan failed.')}</p>
          ${errorsList.length > 0 ? `
            <div class="remediation-strip" style="flex-direction:column; align-items:flex-start; gap:6px;">
              ${errorsList.map((e) => `<div>[${escapeHtml(e.code || 'ERROR')}] ${escapeHtml(e.message || String(e))}</div>`).join('')}
            </div>
          ` : ''}
        </div>
      `;
      return;
    }

    const vulnData = results.vulnerabilities || { status: 'skipped', findings: [], errors: [], summary: { critical: 0, high: 0, medium: 0, low: 0 } };
    const anomalyData = results.anomalies || { total: 0, findings: [], summary: { total: 0, bySeverity: { error: 0, warning: 0, info: 0 } } };
    const components = deriveComponentsView(results);
    const sbom = results.sbom;

    const compStats = report?.components || {
      total: scan.componentCount,
      direct: components.filter((c) => c.dependencyType === 'direct').length,
      transitive: components.filter((c) => c.dependencyType === 'transitive').length,
      workspace: components.filter((c) => c.dependencyType === 'workspace').length,
    };

    const sev = vulnData.summary || { critical: 0, high: 0, medium: 0, low: 0 };
    const vulnFailedOrPartial = vulnData.status === 'failed' || vulnData.status === 'partial';
    const validationValid = Boolean(report?.validation?.valid);

    const kpiStrip = `
      <div class="kpi-grid" style="margin-bottom:18px;">
        <div class="paper-card">
          <div class="kpi-head"><span>Components</span><span>BOM</span></div>
          <div class="kpi-num">${compStats.total}</div>
          <div class="kpi-meta">${compStats.direct} Direct · ${compStats.transitive} Transitive${compStats.workspace ? ` · ${compStats.workspace} WS` : ''}</div>
        </div>
        <div class="paper-card">
          <div class="kpi-head"><span>Vulnerabilities</span><span>OSV ${escapeHtml(String(vulnData.status || 'N/A').toUpperCase())}</span></div>
          <div class="kpi-num ${vulnFailedOrPartial ? 'warn' : (scan.vulnerabilityCount > 0 ? 'crit' : 'clean')}">${scan.vulnerabilityCount}</div>
          <div class="kpi-meta">
            <span class="pill pill-crit">C ${sev.critical || 0}</span>
            <span class="pill pill-high">H ${sev.high || 0}</span>
            <span class="pill pill-med">M ${sev.medium || 0}</span>
          </div>
        </div>
        <div class="paper-card">
          <div class="kpi-head"><span>Anomalies</span><span>GRAPH</span></div>
          <div class="kpi-num ${scan.anomalyCount > 0 ? 'warn' : 'clean'}">${scan.anomalyCount}</div>
          <div class="kpi-meta">13-rule structural audit</div>
        </div>
        <div class="paper-card">
          <div class="kpi-head"><span>Validation</span><span>CDX 1.7</span></div>
          <div class="kpi-num ${validationValid ? 'clean' : 'crit'}">${validationValid ? 'PASS' : 'FAIL'}</div>
          <div class="kpi-meta">${validationValid ? 'Schema & PURL verified' : 'Structural errors detected'}</div>
        </div>
      </div>
    `;

    if (state.activeTab === 'overview') {
      const selectedNode = components.find((c) => c.bomRef === state.selectedNodeRef) || components[0];
      const findings = vulnData.findings || [];
      const rootApp = sbom?.metadata?.component;

      stage.innerHTML = kpiStrip + `
        <div class="split-board">
          <div class="dot-grid-panel">
            <div class="panel-bar">
              <div class="panel-title"><span>◈</span> Dependency Topology (${components.length} pkgs)</div>
              <button type="button" class="btn btn-paper btn-sm" onclick="window.switchDashTab('components')">All Packages →</button>
            </div>
            <div class="topology-canvas">
              <div class="topo-root"><span>◆</span><span>${escapeHtml(rootApp?.name || report?.project?.name || 'root')}@${escapeHtml(rootApp?.version || report?.project?.version || '0.0.0')}</span></div>
              <div class="topo-branches">
                ${components.length === 0 ? '<div style="grid-column:1/-1; text-align:center; color:var(--ink-mute); font-size:13px;">Zero external dependencies resolved.</div>' : components.slice(0, 6).map((c) => `
                  <div class="topo-node ${c.vulnerabilitiesCount > 0 ? 'vuln' : ''}" onclick="window.selectDashNode('${escapeAttr(c.bomRef)}')">
                    <div class="topo-node-name">
                      <span>${escapeHtml(c.name)}</span>
                      ${c.vulnerabilitiesCount > 0 ? `<span class="pill pill-crit">${c.vulnerabilitiesCount} CVE</span>` : '<span class="pill pill-clean">OK</span>'}
                    </div>
                    <div class="topo-node-ver">v${escapeHtml(c.version)} · ${escapeHtml(c.dependencyType)}</div>
                  </div>
                `).join('')}
              </div>
            </div>
            ${selectedNode ? `
              <div class="paper-card-inset" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                <div>
                  <div style="font-family:var(--mono); font-size:10.5px; color:var(--ink-mute);">SELECTED NODE · ${escapeHtml(selectedNode.dependencyType.toUpperCase())}</div>
                  <div style="font-family:var(--mono); font-size:12px; font-weight:500;">${escapeHtml(selectedNode.purl || selectedNode.bomRef)}</div>
                </div>
                <button type="button" class="code-chip" onclick="window.dashCopy('${escapeAttr(selectedNode.purl || selectedNode.bomRef)}', 'PURL')">Copy PURL</button>
              </div>
            ` : ''}
          </div>

          <div class="obsidian-panel">
            <div class="obsidian-head">
              <span>● OSV VULNERABILITY TRIAGE · ${findings.length} FOUND</span>
              <button type="button" class="btn btn-glass btn-sm" style="height:26px; font-size:11px;" onclick="window.switchDashTab('vulnerabilities')">Details</button>
            </div>
            <div class="obsidian-body">
              ${vulnFailedOrPartial ? `
                <div class="obs-item high">
                  <div class="obs-item-top"><span class="obs-id">OSV QUERY ${escapeHtml(vulnData.status.toUpperCase())}</span><span class="pill pill-high">${vulnData.scannedPackages || 0}/${vulnData.totalPackages || 0} CHECKED</span></div>
                  <div class="obs-summary">${escapeHtml((vulnData.warnings && vulnData.warnings[0]) || 'External OSV vulnerability API query did not complete cleanly.')}</div>
                </div>
              ` : ''}
              ${findings.length === 0 && !vulnFailedOrPartial ? `
                <div class="obs-item clean">
                  <div class="obs-item-top"><span class="obs-id">CLEAN SCAN</span><span class="pill pill-clean">${vulnData.scannedPackages || 0}/${vulnData.totalPackages || 0} CHECKED</span></div>
                  <div class="obs-summary">Zero known vulnerable SemVer ranges returned by OSV.dev across ${vulnData.scannedPackages || 0} checked packages.</div>
                  <div class="obs-fix">✓ Verified against live OSV.dev advisories</div>
                </div>
              ` : findings.slice(0, 5).map((f) => {
                const sv = classifyFindingSeverity(f.severity);
                const fixText = f.fixedVersions?.length > 0 ? `Upgrade to ${f.fixedVersions.join(', ')}` : 'No fixed release published';
                return `
                  <div class="obs-item ${sv.itemClass}">
                    <div class="obs-item-top">
                      <span class="obs-id">${escapeHtml(f.id)} · ${escapeHtml(f.packageName)}@${escapeHtml(f.installedVersion)}</span>
                      <span class="pill ${sv.pill}">${escapeHtml(sv.level)}</span>
                    </div>
                    <div class="obs-summary">${escapeHtml(f.summary || f.details || 'Advisory matched installed SemVer range.')}</div>
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                      <span class="obs-fix">→ ${escapeHtml(fixText)}</span>
                      <button type="button" class="btn btn-glass btn-sm" style="height:24px; padding:0 8px; font-size:11px;" onclick="window.dashCopy('${escapeAttr(fixText)}', 'Fix')">Copy Fix</button>
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          </div>
        </div>
      `;
    } else if (state.activeTab === 'components') {
      let list = components;
      if (state.searchQuery) {
        const q = state.searchQuery.toLowerCase();
        list = list.filter((c) => c.name.toLowerCase().includes(q) || c.purl.toLowerCase().includes(q));
      }
      if (state.depTypeFilter !== 'all') {
        list = list.filter((c) => c.dependencyType === state.depTypeFilter);
      }

      stage.innerHTML = kpiStrip + `
        <div class="paper-card" style="padding:18px;">
          <div class="filter-bar">
            <div class="search-box">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
              <input type="text" id="dashCompSearch" class="input-field" placeholder="Search scanned package or PURL..." value="${escapeAttr(state.searchQuery)}">
            </div>
            <div style="min-width:165px;">
              ${customDropdownMarkup({ wrapId: 'dashDepFilterDropdown', id: 'dashDepFilter', menuId: 'dashDepFilterListbox', ariaLabel: 'Filter by dependency scope', placeholder: 'All Scopes' })}
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr><th>Package</th><th>Version</th><th>Scope</th><th>PURL</th><th>SHA Digest</th><th>Status</th></tr>
              </thead>
              <tbody>
                ${list.length === 0 ? '<tr><td colspan="6" style="text-align:center; padding:28px; color:var(--ink-mute);">No matching packages found.</td></tr>' : list.map((c) => `
                  <tr>
                    <td><span class="pkg-name">${escapeHtml(c.name)}</span></td>
                    <td><span style="font-family:var(--mono); font-size:12px;">${escapeHtml(c.version)}</span></td>
                    <td><span class="pill pill-low">${escapeHtml(c.dependencyType)}</span></td>
                    <td><button type="button" class="code-chip" onclick="window.dashCopy('${escapeAttr(c.purl || c.bomRef)}', 'PURL')">${escapeHtml(c.purl || c.bomRef)}</button></td>
                    <td>
                      ${c.hashes && c.hashes.length > 0
                        ? `<button type="button" class="code-chip" onclick="window.dashCopy('${escapeAttr(c.hashes[0].content)}', 'Hash')">✓ ${escapeHtml(c.hashes[0].content.slice(0, 10))}…</button>`
                        : '<span style="font-family:var(--mono); font-size:11px; color:var(--ink-mute);">None</span>'}
                    </td>
                    <td>${c.vulnerabilitiesCount > 0 ? `<span class="pill pill-crit">CVE (${c.vulnerabilitiesCount})</span>` : '<span class="pill pill-clean">Clean</span>'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;

      document.getElementById('dashCompSearch')?.addEventListener('input', (e) => {
        state.searchQuery = e.target.value;
        renderActiveResultStage();
        const next = document.getElementById('dashCompSearch');
        if (next) {
          next.focus();
          next.setSelectionRange(next.value.length, next.value.length);
        }
      });
      bindCustomDropdown(document.getElementById('dashDepFilterDropdown'), {
        items: [
          { value: 'all', label: 'All Scopes', triggerText: 'All Scopes' },
          { value: 'direct', label: 'Direct', triggerText: 'Direct' },
          { value: 'transitive', label: 'Transitive', triggerText: 'Transitive' },
          { value: 'workspace', label: 'Workspace', triggerText: 'Workspace' },
        ],
        value: state.depTypeFilter,
        placeholder: 'All Scopes',
        onSelect: (val) => {
          state.depTypeFilter = val;
          renderActiveResultStage();
        },
      });
    } else if (state.activeTab === 'vulnerabilities') {
      const findings = vulnData.findings || [];
      const errors = vulnData.errors || [];
      stage.innerHTML = kpiStrip + `
        <div class="advisory-stack">
          ${vulnFailedOrPartial ? `
            <article class="advisory-card high">
              <div class="advisory-head">
                <div class="advisory-ids">
                  <span class="pill pill-high">OSV QUERY ${escapeHtml(vulnData.status.toUpperCase())}</span>
                  <span style="font-family:var(--mono); font-size:12px;">${vulnData.scannedPackages || 0}/${vulnData.totalPackages || 0} packages verified</span>
                </div>
              </div>
              <h3 class="advisory-title">Incomplete Vulnerability Verification</h3>
              <p class="advisory-desc">${escapeHtml((vulnData.warnings || []).join(' ') || 'One or more OSV queries failed during scan execution.')}</p>
              ${errors.length > 0 ? `<div class="remediation-strip">${escapeHtml(errors.slice(0, 3).map((e) => `${e.package?.name || 'osv'}: ${e.error}`).join(' · '))}</div>` : ''}
            </article>
          ` : ''}
          ${findings.length === 0 && !vulnFailedOrPartial ? `
            <div class="paper-card" style="text-align:center; padding:40px;">
              <span class="hanko-seal" style="margin:0 auto 10px; background:var(--moss);">安</span>
              <h3 style="margin:0 0 6px; font-family:var(--serif); font-size:26px;">Zero Known Advisories</h3>
              <p style="margin:0; color:var(--ink-soft);">All ${vulnData.scannedPackages || 0} checked packages passed OSV.dev advisory evaluation.</p>
            </div>
          ` : findings.map((f) => {
            const sv = classifyFindingSeverity(f.severity);
            const fixStr = f.fixedVersions?.length > 0 ? `Upgrade ${f.packageName} to ${f.fixedVersions.join(' / ')}` : 'No upstream fix reported';
            const rangeStr = formatAffectedRanges(f.affectedRanges);
            return `
              <article class="advisory-card ${sv.itemClass}">
                <div class="advisory-head">
                  <div class="advisory-ids">
                    <span style="font-family:var(--mono); font-weight:500;">${escapeHtml(f.id)}</span>
                    ${(f.aliases || []).slice(0, 2).map((al) => `<span class="pill pill-low">${escapeHtml(al)}</span>`).join('')}
                    <span class="pill ${sv.pill}">${escapeHtml(sv.level)} · ${escapeHtml(sv.score)}</span>
                    <span class="pill pill-low">${escapeHtml(f.dependencyType || 'unknown')}</span>
                  </div>
                </div>
                <h3 class="advisory-title">${escapeHtml(f.packageName)}@${escapeHtml(f.installedVersion)} — ${escapeHtml(f.summary || 'Known Vulnerability')}</h3>
                <p class="advisory-desc">${escapeHtml(f.details || 'Matched OSV affected SemVer range.')}</p>
                <div class="remediation-strip">
                  <span><strong>Fix:</strong> ${escapeHtml(fixStr)} · <strong>Range:</strong> ${escapeHtml(rangeStr)}</span>
                  <button type="button" class="btn btn-glass btn-sm" style="height:26px;" onclick="window.dashCopy('${escapeAttr(fixStr)}', 'Fix')">Copy Fix</button>
                </div>
              </article>
            `;
          }).join('')}
        </div>
      `;
    } else if (state.activeTab === 'anomalies') {
      const anomalies = anomalyData.findings || [];
      stage.innerHTML = kpiStrip + `
        <div class="advisory-stack">
          ${anomalies.length === 0 ? `
            <div class="paper-card" style="text-align:center; padding:40px;">
              <h3 style="margin:0 0 6px; font-family:var(--serif); font-size:26px;">Zero Structural Anomalies</h3>
              <p style="margin:0; color:var(--ink-soft);">All SBOM components passed all structural, PURL, SemVer, and reference integrity checks.</p>
            </div>
          ` : anomalies.map((a) => {
            const compLabel = a.component?.name ? `${a.component.name}${a.component.version ? '@' + a.component.version : ''}` : (a.component?.bomRef || a.source || 'sbom');
            const sevClass = a.severity === 'error' ? 'crit' : a.severity === 'warning' ? 'high' : 'info';
            return `
              <article class="advisory-card ${sevClass}">
                <div class="advisory-head">
                  <div class="advisory-ids">
                    <span class="pill pill-${escapeAttr(a.severity || 'info')}">${escapeHtml(a.severity || 'info')}</span>
                    <span style="font-family:var(--mono); font-weight:500;">${escapeHtml(a.type)}</span>
                  </div>
                  <span class="code-chip">${escapeHtml(compLabel)}</span>
                </div>
                <p class="advisory-desc" style="margin:0;">${escapeHtml(a.explanation || a.message || '')}</p>
              </article>
            `;
          }).join('')}
        </div>
      `;
    } else if (state.activeTab === 'json') {
      if (!sbom) {
        stage.innerHTML = kpiStrip + '<div class="paper-card" style="padding:36px; text-align:center; color:var(--ink-mute);">No CycloneDX 1.7 SBOM payload available for this scan.</div>';
        return;
      }
      const payload = JSON.stringify(sbom, null, 2);
      stage.innerHTML = kpiStrip + `
        <div class="paper-card">
          <div class="panel-bar">
            <div class="panel-title">Generated CycloneDX 1.7 BOM</div>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <button type="button" class="btn btn-dark btn-sm" onclick="window.downloadScanBomById()">Download SBOM (.cdx.json)</button>
              <button type="button" class="btn btn-paper btn-sm" onclick="window.downloadActiveArtifact('report')">Full Report (.json)</button>
            </div>
          </div>
          <pre class="json-viewer"><code>${escapeHtml(payload)}</code></pre>
        </div>
      `;
    }
  }

  function formatScanOptionLabel(s) {
    return `${s.id.slice(0, 8)} · ${formatScanTime(s.createdAt)} · ${s.componentCount} pkgs`;
  }

  function changeTypeBadge(changeType) {
    if (changeType === 'upgrade') return { cls: 'pill-clean', label: 'UPGRADE' };
    if (changeType === 'downgrade') return { cls: 'pill-crit', label: 'DOWNGRADE' };
    if (changeType === 'metadata-changed') return { cls: 'pill-med', label: 'METADATA' };
    if (changeType === 'version-changed') return { cls: 'pill-high', label: 'VERSION' };
    if (changeType === 'added') return { cls: 'pill-clean', label: 'ADDED' };
    if (changeType === 'removed') return { cls: 'pill-crit', label: 'REMOVED' };
    return { cls: 'pill-low', label: String(changeType || 'CHANGED').toUpperCase() };
  }

  function renderCompareTab(stage) {
    const project = getActiveProject();
    if (!project) {
      stage.innerHTML = '<div class="paper-card" style="padding:36px; text-align:center; color:var(--ink-mute);">Select a project first to compare completed scans.</div>';
      return;
    }

    syncCompareSelections();
    const completed = state.completedScans;

    if (completed.length < 2) {
      stage.innerHTML = `
        <div class="paper-card" style="padding:40px; text-align:center;">
          <span class="hanko-seal" style="margin:0 auto 12px;">比</span>
          <h3 style="margin:0 0 8px; font-family:var(--serif); font-size:26px;">Need Two Completed Scans to Compare</h3>
          <p style="margin:0 auto; max-width:460px; font-size:13.5px; color:var(--ink-soft);">
            This project currently has <strong>${completed.length}</strong> completed scan${completed.length === 1 ? '' : 's'}. Run another SBOM scan on "${escapeHtml(project.name)}" to compare dependency additions, removals, upgrades, and downgrades.
          </p>
        </div>
      `;
      return;
    }

    const cmp = state.compareResult;
    const summary = cmp?.summary || { added: 0, removed: 0, changed: 0, unchanged: 0 };
    const noDiff = cmp && summary.added === 0 && summary.removed === 0 && summary.changed === 0;

    stage.innerHTML = `
      <div class="paper-card" style="padding:18px; margin-bottom:16px;">
        <div class="panel-bar" style="margin-bottom:12px;">
          <div class="panel-title"><span>比</span> Compare Two Project Scans</div>
          <span style="font-family:var(--mono); font-size:11px; color:var(--ink-soft);">${completed.length} completed scans available</span>
        </div>

        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:12px; align-items:end;">
          <div class="form-field" style="margin:0;">
            <label class="form-label" for="compareSourceSelect">Base (Previous) Scan</label>
            ${customDropdownMarkup({ wrapId: 'compareSourceDropdown', id: 'compareSourceSelect', menuId: 'compareSourceListbox', ariaLabel: 'Base Previous Scan', placeholder: 'Select base scan', disabled: state.compareLoading })}
          </div>
          <div class="form-field" style="margin:0;">
            <label class="form-label" for="compareTargetSelect">Target (Current) Scan</label>
            ${customDropdownMarkup({ wrapId: 'compareTargetDropdown', id: 'compareTargetSelect', menuId: 'compareTargetListbox', ariaLabel: 'Target Current Scan', placeholder: 'Select target scan', disabled: state.compareLoading })}
          </div>
          <div>
            <button type="button" id="runCompareBtn" class="btn btn-vermillion" style="width:100%;" ${state.compareLoading ? 'disabled' : ''}>
              ${state.compareLoading ? 'Comparing...' : 'Compare Scans'}
            </button>
          </div>
        </div>

        ${state.compareError ? `
          <div class="advisory-card high" style="margin-top:14px; padding:12px 14px;" id="compareErrorBanner">
            <strong style="font-family:var(--mono); font-size:12px;">COMPARISON ERROR:</strong>
            <span style="font-size:13px;">${escapeHtml(state.compareError)}</span>
          </div>
        ` : ''}
      </div>

      ${cmp ? `
        <div class="kpi-grid" style="margin-bottom:16px;" id="compareSummaryGrid">
          <div class="paper-card">
            <div class="kpi-head"><span>Added</span><span>+</span></div>
            <div class="kpi-num ${summary.added > 0 ? 'warn' : 'clean'}" id="cmpAddedCount">${summary.added}</div>
            <div class="kpi-meta">New packages in target</div>
          </div>
          <div class="paper-card">
            <div class="kpi-head"><span>Removed</span><span>−</span></div>
            <div class="kpi-num ${summary.removed > 0 ? 'warn' : 'clean'}" id="cmpRemovedCount">${summary.removed}</div>
            <div class="kpi-meta">Removed since base scan</div>
          </div>
          <div class="paper-card">
            <div class="kpi-head"><span>Updated / Changed</span><span>Δ</span></div>
            <div class="kpi-num ${summary.changed > 0 ? 'warn' : 'clean'}" id="cmpChangedCount">${summary.changed}</div>
            <div class="kpi-meta">Version or metadata changes</div>
          </div>
          <div class="paper-card">
            <div class="kpi-head"><span>Unchanged</span><span>=</span></div>
            <div class="kpi-num clean" id="cmpUnchangedCount">${summary.unchanged}</div>
            <div class="kpi-meta">Identical dependencies</div>
          </div>
        </div>

        ${noDiff ? `
          <div class="paper-card" style="padding:30px; text-align:center; margin-bottom:16px;" id="compareEmptyDiff">
            <h3 style="margin:0 0 6px; font-family:var(--serif); font-size:24px;">No Dependency Differences Detected</h3>
            <p style="margin:0; font-size:13.5px; color:var(--ink-soft);">
              Both selected scans contain identical dependency inventories (${summary.unchanged} unchanged component${summary.unchanged === 1 ? '' : 's'}).
            </p>
          </div>
        ` : ''}

        ${(cmp.changed || []).length > 0 ? `
          <div class="paper-card" style="padding:18px; margin-bottom:16px;">
            <div class="panel-bar" style="margin-bottom:10px;">
              <div class="panel-title">Updated &amp; Changed Dependencies (${cmp.changed.length})</div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr><th>Package</th><th>Change</th><th>Previous → Current</th><th>Details</th></tr>
                </thead>
                <tbody>
                  ${cmp.changed.map((c) => {
                    const b = changeTypeBadge(c.changeType);
                    const fields = Array.isArray(c.changedFields) && c.changedFields.length > 0
                      ? ` (${c.changedFields.join(', ')})`
                      : '';
                    return `
                      <tr>
                        <td><span class="pkg-name">${escapeHtml(c.name)}</span></td>
                        <td><span class="pill ${b.cls}">${escapeHtml(b.label)}</span></td>
                        <td><span style="font-family:var(--mono); font-size:12px;">${escapeHtml(c.previousVersion || '—')} → ${escapeHtml(c.currentVersion || '—')}</span></td>
                        <td style="font-size:12.5px; color:var(--ink-soft);">${escapeHtml(c.explanation || '')}${escapeHtml(fields)}</td>
                      </tr>
                    `;
                  }).join('')}
                </tbody>
              </table>
            </div>
          </div>
        ` : ''}

        ${(cmp.added || []).length > 0 ? `
          <div class="paper-card" style="padding:18px; margin-bottom:16px;">
            <div class="panel-bar" style="margin-bottom:10px;">
              <div class="panel-title">Added Dependencies (${cmp.added.length})</div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Package</th><th>Version</th><th>PURL</th><th>Notes</th></tr></thead>
                <tbody>
                  ${cmp.added.map((a) => `
                    <tr>
                      <td><span class="pkg-name">${escapeHtml(a.name)}</span></td>
                      <td><span class="pill pill-clean">${escapeHtml(a.version || 'unspecified')}</span></td>
                      <td><span style="font-family:var(--mono); font-size:11.5px;">${escapeHtml(a.purl || a.bomRef || '—')}</span></td>
                      <td style="font-size:12.5px; color:var(--ink-soft);">${escapeHtml(a.explanation || '')}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          </div>
        ` : ''}

        ${(cmp.removed || []).length > 0 ? `
          <div class="paper-card" style="padding:18px; margin-bottom:16px;">
            <div class="panel-bar" style="margin-bottom:10px;">
              <div class="panel-title">Removed Dependencies (${cmp.removed.length})</div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Package</th><th>Removed Version</th><th>PURL</th><th>Notes</th></tr></thead>
                <tbody>
                  ${cmp.removed.map((r) => `
                    <tr>
                      <td><span class="pkg-name">${escapeHtml(r.name)}</span></td>
                      <td><span class="pill pill-crit">${escapeHtml(r.version || 'unspecified')}</span></td>
                      <td><span style="font-family:var(--mono); font-size:11.5px;">${escapeHtml(r.purl || r.bomRef || '—')}</span></td>
                      <td style="font-size:12.5px; color:var(--ink-soft);">${escapeHtml(r.explanation || '')}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          </div>
        ` : ''}

        ${(cmp.unchanged || []).length > 0 ? `
          <div class="paper-card" style="padding:18px;">
            <div class="panel-bar" style="margin-bottom:10px;">
              <div class="panel-title">Unchanged Dependencies (${cmp.unchanged.length})</div>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Package</th><th>Version</th><th>PURL</th></tr></thead>
                <tbody>
                  ${cmp.unchanged.map((u) => `
                    <tr>
                      <td><span class="pkg-name">${escapeHtml(u.name)}</span></td>
                      <td><span style="font-family:var(--mono); font-size:12px;">${escapeHtml(u.version || 'unspecified')}</span></td>
                      <td><span style="font-family:var(--mono); font-size:11.5px;">${escapeHtml(u.purl || u.bomRef || '—')}</span></td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          </div>
        ` : ''}
      ` : `
        <div class="paper-card" style="padding:32px; text-align:center;">
          <p style="margin:0; font-size:13.5px; color:var(--ink-soft);">
            Select a base scan and target scan above, then click <strong>Compare Scans</strong> to run real dependency comparison and store the diff in PostgreSQL.
          </p>
        </div>
      `}
    `;

    const compareItems = completed.map((s) => ({
      value: s.id,
      label: `${s.id.slice(0, 8)} · ${formatScanTime(s.createdAt)}`,
      meta: `${s.componentCount} pkgs`,
      triggerText: formatScanOptionLabel(s),
    }));

    bindCustomDropdown(document.getElementById('compareSourceDropdown'), {
      items: compareItems,
      value: state.compareSourceId,
      placeholder: 'Select base scan',
      disabled: state.compareLoading,
      onSelect: (val) => {
        state.compareSourceId = val || null;
        state.compareError = null;
        renderActiveResultStage();
      },
    });

    bindCustomDropdown(document.getElementById('compareTargetDropdown'), {
      items: compareItems,
      value: state.compareTargetId,
      placeholder: 'Select target scan',
      disabled: state.compareLoading,
      onSelect: (val) => {
        state.compareTargetId = val || null;
        state.compareError = null;
        renderActiveResultStage();
      },
    });

    document.getElementById('runCompareBtn')?.addEventListener('click', () => {
      runSelectedComparison();
    });
  }

  async function runSelectedComparison() {
    if (!state.compareSourceId || !state.compareTargetId) {
      state.compareError = 'Select two distinct completed scans to compare.';
      renderActiveResultStage();
      return;
    }

    if (state.compareSourceId === state.compareTargetId) {
      state.compareError = 'Cannot compare a scan against itself. Choose two different scans.';
      renderActiveResultStage();
      return;
    }

    state.compareLoading = true;
    state.compareError = null;
    renderActiveResultStage();

    try {
      const res = await apiJson(`/api/scans/${state.compareSourceId}/compare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetScanId: state.compareTargetId }),
      });

      state.compareResult = res.comparison;
      showToast('SBOM comparison completed and saved');
    } catch (err) {
      state.compareError = err.message || 'SBOM comparison failed';
      showToast(`Compare failed: ${state.compareError}`);
    } finally {
      state.compareLoading = false;
      renderActiveResultStage();
    }
  }

  window.switchDashTab = function (tab) {
    state.activeTab = tab;
    document.querySelectorAll('#resultTabs .preview-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
    });
    renderActiveResult();
  };

  window.downloadActiveArtifact = function (artifact) {
    const scan = getActiveScan();
    if (scan) downloadScanArtifact(scan, artifact);
  };

  window.selectDashNode = function (bomRef) {
    state.selectedNodeRef = bomRef;
    renderActiveResultStage();
  };

  window.dashCopy = function (text, label) {
    copyText(text, label);
  };

  function copyText(text, label) {
    navigator.clipboard.writeText(text).then(() => {
      showToast(`Copied ${label || 'value'} to clipboard`);
    }).catch(() => {
      showToast('Clipboard copy unavailable');
    });
  }

  async function downloadScanArtifact(scan, artifact) {
    try {
      const res = await fetch(resolveApiUrl(`/api/scans/${scan.id}/download/${encodeURIComponent(artifact)}`), {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });

      if (!res.ok) {
        const errPayload = await res.json().catch(() => ({}));
        throw new Error(errPayload.error || `Download failed (${res.status})`);
      }

      const disposition = res.headers.get('content-disposition') || '';
      const nameMatch = disposition.match(/filename="([^"]+)"/i);
      const fallbackName = `${scan.id.slice(0, 8)}-${artifact === 'sbom' ? 'sbom.cdx.json' : `${artifact}.json`}`;
      const filename = (nameMatch ? nameMatch[1] : fallbackName).replace(/[^a-zA-Z0-9._-]/g, '-');

      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objectUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      showToast(`Downloaded ${filename}`);
    } catch (err) {
      showToast(err.message || `Unable to download ${artifact} report`);
    }
  }

  function showToast(msg) {
    const toast = document.getElementById('toastNotice');
    const text = document.getElementById('toastText');
    if (!toast || !text) return;
    text.textContent = msg;
    toast.classList.add('show');
    window.clearTimeout(toast._t);
    toast._t = window.setTimeout(() => toast.classList.remove('show'), 2800);
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function escapeAttr(s) {
    return escapeHtml(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
