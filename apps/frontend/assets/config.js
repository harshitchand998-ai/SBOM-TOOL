/**
 * Runtime frontend configuration for API endpoints and Google OAuth navigation.
 * Uses relative `/api/*` URLs by default for unified same-origin hosting while supporting
 * explicit cross-origin backend URLs configured via `<meta name="sbom-api-url">` or
 * `window.__SBOM_ENV__.API_BASE_URL` during static frontend deployments.
 */
(function () {
  'use strict';

  function normalizeApiBaseUrl(rawValue) {
    if (typeof rawValue !== 'string') return '';
    const trimmed = rawValue.trim();
    if (!trimmed) return '';
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return '';
      }
      return parsed.origin;
    } catch {
      return '';
    }
  }

  function resolveApiBaseUrl() {
    if (window.__SBOM_ENV__ && typeof window.__SBOM_ENV__.API_BASE_URL === 'string') {
      const fromGlobal = normalizeApiBaseUrl(window.__SBOM_ENV__.API_BASE_URL);
      if (fromGlobal) return fromGlobal;
    }
    const metaEl = document.querySelector('meta[name="sbom-api-url"]');
    if (metaEl && typeof metaEl.getAttribute('content') === 'string') {
      return normalizeApiBaseUrl(metaEl.getAttribute('content'));
    }
    return '';
  }

  function getApiBaseUrl() {
    return resolveApiBaseUrl();
  }

  function apiUrl(apiPath) {
    const cleanPath = String(apiPath || '').startsWith('/') ? String(apiPath) : `/${String(apiPath || '')}`;
    const base = resolveApiBaseUrl();
    return base ? `${base}${cleanPath}` : cleanPath;
  }

  function apiFetch(apiPath, options = {}) {
    return fetch(apiUrl(apiPath), {
      credentials: 'include',
      cache: 'no-store',
      ...options,
    });
  }

  window.AgenticConfig = {
    getApiBaseUrl,
    apiUrl,
    apiFetch,
  };
})();
