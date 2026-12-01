# Production Deployment Guide — SBOM-TOOL

This guide covers deploying **SBOM-TOOL** (`apps/backend`, `apps/frontend`, `@sbom-tool/engine`) safely to production on Linux hosts, containers, or PaaS providers (Render, Railway, Fly.io, AWS ECS/EC2, Cloudflare Pages/Vercel + managed PostgreSQL).

---

## 1. Recommended Hosting Architecture

Two clean production topologies are supported:

### Option A — Unified Single-Origin Hosting (Recommended Default)
`apps/backend/server.js` serves both the `/api/*` endpoints and static assets from `apps/frontend/` behind one TLS reverse proxy (Nginx, Caddy, Cloudflare, or PaaS TLS termination):

```text
Browser ──HTTPS──▶ TLS Reverse Proxy (Port 443)
                       └──▶ Node.js (apps/backend/server.js @ 0.0.0.0:3000)
                               ├── Static UI (apps/frontend/)
                               ├── REST API & OAuth (/api/*)
                               ├── @sbom-tool/engine (in-process scanner + OSV.dev HTTPS)
                               └── PostgreSQL 15+ (TLS / Private Network)
```

**Why Unified Single-Origin is recommended:**
- Session cookies stay strictly same-origin (`HttpOnly; Secure; SameSite=Lax`).
- Zero CORS complexity or cross-site cookie blocking in Safari/Firefox/Chrome privacy modes.
- Simple Google OAuth redirect URL (`https://sbom.example.com/api/auth/google/callback`).

### Option B — Split Frontend + Backend Hosting (Cross-Origin)
Host `apps/frontend/` on a static CDN/edge host (`https://app.example.com`) and `apps/backend/` as a separate Node web service (`https://api.example.com`):

- Frontend injects `<meta name="sbom-api-url" content="https://api.example.com">` via `npm run configure --workspace=apps/frontend`.
- Backend sets `FRONTEND_URL=https://app.example.com`, `CORS_ALLOWED_ORIGINS=https://app.example.com`, and `COOKIE_SAME_SITE=None` (with HTTPS + `COOKIE_SECURE=true`).
- Both origins share cookie-backed sessions over TLS (`credentials: 'include'`).

---

## 2. Frontend Deployment Instructions

The frontend is pure static HTML5, CSS3, and Vanilla ES5/IIFE JavaScript with no bundler step required.

### Unified Mode (Served by `apps/backend`)
No extra frontend build step is needed. Ensure `<meta name="sbom-api-url" content="">` remains empty so all `AgenticConfig` requests use relative `/api/*` paths.

### Split Static Hosting Mode (Netlify / Cloudflare Pages / Vercel / S3 + CloudFront)
1. Configure your static host publish directory to `apps/frontend`.
2. Run the configuration helper during deploy (or set `<meta name="sbom-api-url">` in HTML):
   ```bash
   API_BASE_URL=https://api.example.com npm run configure --workspace=apps/frontend
   ```
3. Run static syntax validation before publishing:
   ```bash
   npm run check:frontend
   ```
4. Ensure HTTPS is enforced across all pages (`index.html`, `login.html`, `dashboard.html`, `about.html`). If using external CDN caching, configure short/no cache (`no-cache`) on `.html` files and longer caching (`public, max-age=3600` or content-hash invalidation) on `assets/*`.

### Standalone Node Static Preview (`apps/frontend/serve.js`)
If running `apps/frontend` via its built-in Node server behind a proxy:
```bash
HOST=0.0.0.0 PORT=8080 API_BASE_URL=https://api.example.com npm start --workspace=apps/frontend
```

---

## 3. Backend Deployment Instructions

### Runtime Requirements
- **Node.js**: `>= 18.0.0` (Node 20 LTS or 22 LTS recommended; tested on Node 24).
- **Network**: Outbound HTTPS access to `https://api.osv.dev`, `https://oauth2.googleapis.com`, and `https://www.googleapis.com`.
- **Single-Replica / Sticky-Session Note**: Background scans and auth rate limits run inside the Node process. Run one backend replica per instance unless you replace the in-memory rate limiter with Redis and decouple background scan execution into an external worker queue.

### Install & Boot Commands
From repository root:
```bash
# Install workspace dependencies deterministically
npm ci

# Verify backend, engine, and frontend syntax
npm run check:all

# Run database migrations safely before boot
npm run db:migrate

# Start production API server (binds to 0.0.0.0:PORT by default in NODE_ENV=production)
NODE_ENV=production npm start
```

### Proxy Trust, HTTPS & Graceful Shutdown
- `NODE_ENV=production` automatically binds `HOST=0.0.0.0` and enables `TRUST_PROXY=1` (`app.set('trust proxy', 1)`), HSTS headers on HTTPS traffic, `COOKIE_SECURE=true`, and `keepAliveTimeout = 65000ms` (safely above standard 60s load-balancer idle timeouts).
- On `SIGINT` / `SIGTERM`, `apps/backend/server.js` immediately transitions `/api/health` and `/api/health/live` to `503`, stops accepting new connections (`server.close` + `closeIdleConnections`), waits up to `SHUTDOWN_TIMEOUT_MS` (default `15000ms`) for active scan jobs to persist completion/failure, and closes the PostgreSQL connection pool cleanly.

---

## 4. PostgreSQL Setup & Migrations

> **Using Neon Serverless PostgreSQL + Render?** See the dedicated [Neon PostgreSQL Migration & Hosting Guide](NEON_DATABASE_MIGRATION.md) for pooled vs. direct connection strings, PgBouncer settings, Render environment configuration, verification queries, and optional manual data migration steps.

### Provisioning
1. Create a PostgreSQL (`15+` or `16+`) database (e.g. `sbom_tool` or Neon `neondb`) and dedicated least-privilege database user.
2. Enable TLS on managed cloud databases (`?sslmode=require` in `DATABASE_URL` or `DB_SSL=true`). TLS is enabled automatically for `sslmode=require`/`verify-ca`/`verify-full` and `*.neon.tech` hosts.
3. Leave `DB_SSL_REJECT_UNAUTHORIZED=true` (strict certificate validation). If your cloud provider issues a custom root CA certificate, provide it via `NODE_EXTRA_CA_CERTS=/path/to/ca-certificate.crt` rather than disabling verification.
4. For **Neon `-pooler` (PgBouncer)** deployments, set `DATABASE_URL` to the pooled connection string and optionally set `DIRECT_DATABASE_URL` to the unpooled Neon connection string (without `-pooler`) for dedicated migration runs.

### Running Migrations Safely
Migrations live in `apps/backend/database/migrations/`:
- `001_initial_auth.sql` — `users` and `sessions`
- `002_projects_and_scans.sql` — `projects`, `scans`, and `scan_results` JSONB storage
- `003_scan_comparisons.sql` — `scan_comparisons` JSONB inventory diff cache
- `004_google_oauth.sql` — `google_id`, `profile_image`, `auth_provider`, `email_verified`, nullable `password_hash`, and session re-authentication metadata

Run migrations idempotently against either a brand-new database or an existing database:
```bash
npm run db:migrate
```
Migrations use `pg_advisory_xact_lock` inside a PostgreSQL transaction tracked in `schema_migrations`, so concurrent container starts never race, transaction-mode poolers (`-pooler`) remain safe, and existing user/scan data is preserved.

---

## 5. Production Environment Variables

Never commit `.env` or secrets to Git. Configure these variables in your hosting control panel or secret manager:

| Variable | Required | Default / Prod Behavior | Description |
| :--- | :--- | :--- | :--- |
| `NODE_ENV` | Yes | `production` | Enables strict secret checks, `0.0.0.0` bind, HTTPS cookies, HSTS, and proxy trust. |
| `PORT` | No | `3000` | HTTP listen port injected by host. |
| `HOST` | No | `0.0.0.0` (prod) / `127.0.0.1` (dev) | Network bind address. |
| `TRUST_PROXY` | No | `1` (prod) / `false` (dev) | Express proxy hop count/setting (`1`, `true`, `loopback`, etc.). |
| `DATABASE_URL` | Yes | — | `postgresql://user:pass@host:5432/db` URI (use Neon `-pooler` URI in runtime). |
| `DIRECT_DATABASE_URL` | No | `null` | Optional unpooled PostgreSQL URI (without `-pooler`) preferred by `npm run db:migrate`. |
| `DB_POOL_MAX` | No | `10` | Maximum `pg.Pool` connections. |
| `DB_SSL` | Managed DB | `false` (auto if `sslmode=require` or `*.neon.tech`) | Enables PostgreSQL TLS encryption. |
| `DB_SSL_REJECT_UNAUTHORIZED` | No | `true` | Strict TLS cert verification for PostgreSQL. |
| `DB_STATEMENT_TIMEOUT_MS` | No | `30000` | PostgreSQL query timeout (`query_timeout` + `statement_timeout` on unpooled hosts). |
| `DB_CONNECTION_TIMEOUT_MS` | No | `15000` | Pool connection handshake timeout (accommodates Neon cold compute wakeups). |
| `DB_IDLE_TIMEOUT_MS` | No | `30000` | Idle client eviction timeout in `ms`. |
| `SESSION_SECRET` | Yes (Prod) | — | Cryptographically random secret (`>= 32` chars; generate with `openssl rand -hex 32`). |
| `SESSION_TTL_HOURS` | No | `24` | Session cookie lifetime in hours. |
| `APP_ORIGIN` | Recommended | `null` | Canonical backend public origin (`https://api.example.com` or `https://sbom.example.com`). |
| `FRONTEND_URL` | Split Deploy | `null` | Canonical frontend origin for OAuth redirects when UI is hosted separately. |
| `CORS_ALLOWED_ORIGINS` | Split Deploy | empty | Comma-separated allowed browser origins (`https://app.example.com`). Wildcards forbidden. |
| `COOKIE_SAME_SITE` | Split Deploy | `Lax` | Set `None` (requires HTTPS + `COOKIE_SECURE=true`) only for cross-site frontend/backend domains. |
| `COOKIE_SECURE` | No | `true` (prod) | Forces `Secure` flag on session and OAuth state cookies. |
| `GOOGLE_CLIENT_ID` | Optional | empty | Google Cloud OAuth 2.0 Web Client ID. |
| `GOOGLE_CLIENT_SECRET` | Optional | empty | Google Cloud OAuth 2.0 Client Secret (never exposed to frontend). |
| `GOOGLE_CALLBACK_URL` | Optional | empty | Exact backend callback URI (`https://<api-domain>/api/auth/google/callback`). |
| `UPLOAD_TEMP_DIR` | No | OS `os.tmpdir()` | Temporary scratch directory for ephemeral scan extraction (cleaned in `finally` + startup GC). |
| `MAX_UPLOAD_SIZE_MB` | No | `25` | Max upload payload in MiB enforced by Multer and backend validation. |
| `MAX_UPLOAD_FILES` | No | `500` | Max manifest/lockfile count per scan upload. |
| `SCAN_TIMEOUT_MS` | No | `120000` | Max time per SBOM engine scan execution before timeout failure. |
| `OSV_TIMEOUT_MS` | No | `15000` | Per-request OSV API HTTP timeout. |
| `OSV_MAX_RETRIES` | No | `3` | Retry count with backoff for transient OSV API failures. |
| `SHUTDOWN_TIMEOUT_MS` | No | `15000` | Bounded wait for active scan jobs on `SIGINT`/`SIGTERM`. |

---

## 6. Google OAuth Production Setup

1. In Google Cloud Console → **APIs & Services** → **OAuth consent screen**:
   - Configure app name, support email, privacy/terms URLs, and publish consent screen status to **In production** (or list testers during **Testing**).
   - Required scopes: `openid`, `email`, `profile`.
2. In **Credentials** → **OAuth 2.0 Client IDs** (Web application):
   - **Authorized JavaScript origins**:
     - Unified mode: `https://sbom.example.com`
     - Split mode: `https://app.example.com` (and optionally `https://api.example.com`)
   - **Authorized redirect URIs**:
     - Always points to your backend callback route: `https://<backend-domain>/api/auth/google/callback`
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_CALLBACK_URL` in production backend environment variables. Never copy `GOOGLE_CLIENT_SECRET` into frontend build files.

---

## 7. File Storage Architecture & Lifecycle

- **Ephemeral Scratch Only**: `multer.memoryStorage()` buffers strictly validated upload payloads (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, unsupported lockfiles for diagnostics). `materializeTempProject()` writes files temporarily with `0o700` directory / `0o600` file permissions inside `UPLOAD_TEMP_DIR` (`os.tmpdir()` by default) solely for SBOM engine directory scanning.
- **Durable Persistence in PostgreSQL**: All outputs (`sbom_json`, `vulnerability_json`, `anomaly_json`, `report_json`, `comparison_json`) are stored inside PostgreSQL `JSONB` tables after stripping server temp paths (`redactFilesystemPaths`).
- **Guaranteed Cleanup**:
  - `runBackgroundScan()` deletes the temporary `sbom-scan-*` directory inside its `finally` block.
  - On process startup, `cleanupOrphanedTempProjects(config.uploadTempDir)` removes stale `sbom-scan-*` directories older than 6 hours left behind by an unclean crash, alongside `recoverInterruptedScans()`.
- **Production Scaling Guidance**: Because raw uploaded files never persist past scan completion, external object storage (S3/R2/GCS) is not required unless you later decouple upload intake from remote scan workers.

---

## 8. Health Checks

Configure platform health probes against the Express backend:

- **Readiness Probe (Preferred for Load Balancers)**: `GET /api/health`
  - Returns `200 OK` `{ "status": "ok", "database": "connected", "uptimeSeconds": ..., "timestamp": "..." }` when PostgreSQL responds and server is active.
  - Returns `503 Service Unavailable` during PostgreSQL outages or graceful shutdown drain.
- **Liveness Probe**: `GET /api/health/live`
  - Returns `200 OK` while the Node event loop is live and not draining (`503` once shutdown starts).

---

## 9. Troubleshooting Guide

- **`502 Bad Gateway` on PaaS container health check**: Confirm `NODE_ENV=production` is set (or `HOST=0.0.0.0` explicitly) and platform health check hits `/api/health`.
- **Users logged out immediately / session cookie missing in Split Hosting**:
  - Ensure both frontend and backend use HTTPS.
  - Ensure `COOKIE_SAME_SITE=None` and `COOKIE_SECURE=true` are set on the backend.
  - Ensure `CORS_ALLOWED_ORIGINS` and `FRONTEND_URL` match the exact frontend origin (`https://app.example.com` without trailing slash).
- **`403 CSRF_ORIGIN_MISMATCH` or `CORS_FORBIDDEN`**: Verify `CORS_ALLOWED_ORIGINS` / `FRONTEND_URL` matches browser `Origin` case-insensitively and `TRUST_PROXY=1` is active behind HTTPS proxy termination.
- **Google OAuth `redirect_uri_mismatch`**: Confirm `GOOGLE_CALLBACK_URL` in backend env matches the Google Cloud Console Authorized Redirect URI character-for-character (scheme, domain, path `/api/auth/google/callback`).
- **All users hit Auth Rate Limiter together (`429`)**: Verify `TRUST_PROXY` matches your proxy hop count (`1` for single reverse proxy) so Express resolves `req.ip` from `X-Forwarded-For`.
- **PostgreSQL `self signed certificate` / TLS connection error**: Set `DB_SSL=true`, keep `DB_SSL_REJECT_UNAUTHORIZED=true`, and mount your cloud provider CA via `NODE_EXTRA_CA_CERTS`. Only set `DB_SSL_REJECT_UNAUTHORIZED=false` as a temporary workaround if your provider mandates non-verified certs.
