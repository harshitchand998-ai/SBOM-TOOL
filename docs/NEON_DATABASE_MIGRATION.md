# Neon PostgreSQL Migration & Hosting Guide — SBOM-TOOL

This guide explains how to host **SBOM-TOOL**'s production PostgreSQL database on **Neon** while running the Node.js / Express backend on **Render** (and keeping local PostgreSQL development working unchanged).

> **Safety Guarantee**: No local database records are modified, exported, or deleted automatically. Fresh Neon deployments start empty and apply migrations `001`–`004` cleanly.

---

## 1. Compatibility Summary (`pg` + Neon Architecture)

`apps/backend` uses `pg` (`pg.Pool`) with standard parameterized SQL, `JSONB` payloads, transactions (`BEGIN`/`COMMIT`/`ROLLBACK`), and atomic migrations:

- **SSL / TLS Auto-Detection (`apps/backend/config/database.js` & `env.js`)**: Automatically enables verified TLS (`ssl: { rejectUnauthorized: true }`) for URIs containing `?sslmode=require` / `verify-ca` / `verify-full` or targeting `*.neon.tech`. Supports Neon URIs containing `&channel_binding=require`.
- **PgBouncer (`-pooler`) Safety**: Neon pooled hostnames (`ep-*-pooler.*.aws.neon.tech`) run PgBouncer in transaction mode. `buildPoolConfig()` uses client-side `query_timeout` instead of injecting `statement_timeout` as a PostgreSQL startup parameter when connecting through `-pooler`, avoiding `unsupported startup parameter: statement_timeout`.
- **No Prepared Statement Conflicts**: All repositories (`user`, `session`, `project`, `scan`, `comparison`) use un-named parameterized queries (no persistent named prepared statements) and short transactions cleanly compatible with PgBouncer transaction pooling.
- **Neon Scale-to-Zero Cold Starts**: `DB_CONNECTION_TIMEOUT_MS` defaults to `15000` (15 seconds) with `keepAlive: true` so cold Neon compute wakeups succeed reliably, while `closeDatabase(pool)` drains connections gracefully on `SIGTERM`/`SIGINT`.
- **Transaction-Safe Advisory Locks (`apps/backend/database/migrate.js`)**: `runMigrations()` acquires `pg_advisory_xact_lock` inside a PostgreSQL transaction, so migrations work on both **direct** connections (`DIRECT_DATABASE_URL`) and **pooled** connections (`DATABASE_URL`).

---

## 2. Step-by-Step: Create a Neon Project & Obtain Connection Strings

1. Sign in to the [Neon Console](https://console.neon.tech/) and click **New Project**.
2. Choose PostgreSQL **16** (or **15**+), select the **same cloud region as your Render Web Service** (for example `aws-us-east-1` / Oregon / Frankfurt matching Render to minimize latency), and create the project.
3. Open **Dashboard → Connect** (or **Connection Details**):
   - Select your branch (typically `main`), database (typically `neondb`), and role (e.g. `neondb_owner`).
   - Toggle **Connection pooling ON** and copy the **Pooled connection string** (`...-pooler.<region>.aws.neon.tech/...?sslmode=require`):
     ```text
     postgresql://<role>:<password>@ep-<endpoint>-pooler.<region>.aws.neon.tech/neondb?sslmode=require&channel_binding=require
     ```
     Use this as **`DATABASE_URL`** for the Render runtime web service.
   - Toggle **Connection pooling OFF** (or remove `-pooler` from the hostname) to get the **Direct connection string**:
     ```text
     postgresql://<role>:<password>@ep-<endpoint>.<region>.aws.neon.tech/neondb?sslmode=require
     ```
     *(Optional recommended)* Use this as **`DIRECT_DATABASE_URL`** for `npm run db:migrate`, `psql`, and `pg_dump`/`pg_restore`.

> **Never commit real Neon credentials or `.env` files to Git.** Verify `.env` stays ignored with `git check-ignore -v .env`.

---

## 3. Configure Environment Variables in Render

In the **Render Dashboard → Your Web Service → Environment**, add the following environment variables (without quotes or placeholder values):

| Key | Value / Guidance |
| :--- | :--- |
| `NODE_ENV` | `production` |
| `DATABASE_URL` | Your **Pooled** Neon PostgreSQL URI (`...ep-...-pooler...sslmode=require...`) |
| `DIRECT_DATABASE_URL` | *(Optional recommended)* Your **Direct** Neon URI (without `-pooler`) used automatically by `npm run db:migrate` |
| `DB_POOL_MAX` | `10` (recommended per Render instance alongside Neon PgBouncer) |
| `DB_CONNECTION_TIMEOUT_MS` | `15000` (tolerates Neon free/scale-to-zero compute wakeups) |
| `DB_STATEMENT_TIMEOUT_MS` | `30000` |
| `DB_SSL_REJECT_UNAUTHORIZED` | `true` |
| `SESSION_SECRET` | Random 64-hex secret (`openssl rand -hex 32`) |
| `APP_ORIGIN` | Your Render URL (e.g. `https://sbom-tool.onrender.com`) |
| `GOOGLE_CLIENT_ID` | *(If using Google OAuth)* Google OAuth Web Client ID |
| `GOOGLE_CLIENT_SECRET` | *(If using Google OAuth)* Google OAuth Client Secret |
| `GOOGLE_CALLBACK_URL` | `https://sbom-tool.onrender.com/api/auth/google/callback` |

For **Render Web Service Settings**:
- **Build Command**: `npm ci`
- **Pre-Deploy Command** *(if on paid plan)* or Boot Command: `npm run db:migrate`
- **Start Command**: `npm run db:migrate && npm start` (safe because `npm run db:migrate` is idempotent via `schema_migrations`, OR run `npm run db:migrate` before deploying)
- **Health Check Path**: `/api/health`

*(Refer to [docs/PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md) for full Unified vs Split hosting and Google OAuth production details.)*

---

## 4. Run Database Migrations Against a Fresh Neon Database

You can run the existing migrations (`001`–`004`) against a brand-new Neon database from your local workstation before booting Render (using a one-off shell env variable so your local `.env` stays pointed at localhost):

```bash
# Pass your Neon Direct URI in-line (keeps local .env untouched)
DATABASE_URL="postgresql://<role>:<password>@ep-<endpoint>.<region>.aws.neon.tech/neondb?sslmode=require" \
  npm run db:migrate
```

Expected output on a fresh database:
```text
Applied PostgreSQL migrations: 001, 002, 003, 004
```

Re-running the command confirms idempotency:
```text
PostgreSQL schema is already up to date.
```

> **Note**: Both `DATABASE_URL` (pooled) + `DIRECT_DATABASE_URL` (direct) work with `npm run db:migrate`. When both are present in Render's environment, `migrate.js` and `initializeDatabase()` automatically prefer `DIRECT_DATABASE_URL` for schema migrations and `DATABASE_URL` for runtime application pooling.

---

## 5. Verify Tables, Constraints, and Indexes in Neon

Run this verification query in **Neon Console → SQL Editor** or via `psql "$NEON_DIRECT_URL"`:

```sql
-- 1. Confirm applied migration versions (expected: 001, 002, 003, 004)
SELECT version, name, applied_at
FROM schema_migrations
ORDER BY version ASC;

-- 2. Confirm all application tables exist
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public'
ORDER BY table_name;

-- 3. Confirm all custom indexes exist
SELECT tablename, indexname
FROM pg_indexes
WHERE schemaname = 'public'
ORDER BY tablename, indexname;
```

Expected tables (`7`):
- `projects`
- `scan_comparisons`
- `scan_results`
- `scans`
- `schema_migrations`
- `sessions`
- `users`

Expected custom indexes (`16`) alongside primary keys & unique constraints:
- `users`: `idx_users_email_lower`, `idx_users_google_id`, `idx_users_auth_provider`
- `sessions`: `idx_sessions_expires_at`, `idx_sessions_token_hash`, `idx_sessions_user_id`
- `projects`: `idx_projects_user_id`, `idx_projects_user_updated`
- `scans`: `idx_scans_project_created`, `idx_scans_status`, `idx_scans_user_created`
- `scan_results`: `idx_scan_results_scan_id`
- `scan_comparisons`: `idx_scan_comparisons_pair`, `idx_scan_comparisons_project_created`, `idx_scan_comparisons_source_scan`, `idx_scan_comparisons_target_scan`

---

## 6. Post-Deployment End-to-End Verification Checklist

Once deployed on Render against Neon, verify every user flow against your production URL:

1. **Health Check**: `GET https://<your-app>/api/health` returns HTTP `200` with `{ "status": "ok", "database": "connected", ... }`.
2. **Signup & Session**: Register a new account via `POST /api/auth/register` (or `/login.html`), confirm dashboard redirect and persistent reload (`sessions` row in Neon).
3. **Login / Google OAuth**: Log out and log back in via email/password and **Continue with Google** (if Google credentials are configured).
4. **Account Password Management**: Open **Account Settings**, test password change (or Set Password for Google-first account).
5. **Project Persistence**: Create a project, refresh the page, verify the project appears in the custom dropdown (`projects` row persisted).
6. **Upload & SBOM Scan**: Click **Upload & Scan**, select an npm project containing `package.json` + `package-lock.json`, confirm scan reaches `completed` and displays component/vulnerability/anomaly metrics (`scans` and `scan_results` JSONB persisted).
7. **Scan History & Reload**: Reload the page, open **Scan History**, load a past scan, verify metrics and details reload from Neon.
8. **SBOM Comparison**: Run at least 2 scans on the same project and run a comparison, reload, verify `scan_comparisons` persistence.
9. **Four Report Downloads**: Download all 4 artifacts (`sbom.json`, `vulnerabilities.json`, `anomalies.json`, `report.json`) and confirm valid JSON payloads.

---

## 7. Optional: Safe Manual Migration of Existing Local Data to Neon

If you ever want to copy existing local development users/projects/scans to Neon intentionally:

1. **First run schema migrations on Neon** (Section 4 above) using the empty Neon database so schema & `schema_migrations` match cleanly.
2. **Export data-only (never schema conflicts) from local PostgreSQL** without modifying or deleting any local rows:
   ```bash
   # Read local DB cleanly into a backup archive (custom format) or plain SQL data dump
   pg_dump "$LOCAL_DATABASE_URL" \
     --data-only \
     --no-owner \
     --no-privileges \
     --exclude-table=schema_migrations \
     --exclude-table=sessions \
     -Fc -f sbom_local_data.dump
   ```
   *(Excluding `sessions` prevents stale local session hashes from carrying over; omitting `--clean` leaves local data completely untouched.)*
3. **Restore into Neon using Neon's Direct (unpooled) connection string**:
   ```bash
   pg_restore \
     --dbname="$NEON_DIRECT_URL" \
     --data-only \
     --no-owner \
     --no-privileges \
     --disable-triggers \
     sbom_local_data.dump
   ```
   *(Or if Neon requires superuser-free FK ordering without `--disable-triggers`, restore data table-by-table in dependency order: `users` → `projects` → `scans` → `scan_results` → `scan_comparisons`.)*
4. **Verify row counts** on both local and Neon databases, then delete the temporary `sbom_local_data.dump` file from disk once verified.

---

## 8. Keeping Local Development Unchanged

Your local workstation `.env` continues connecting cleanly to local PostgreSQL (`postgresql://postgres:...@localhost:5432/sbom_tool`, `DB_SSL=false`) with zero Neon dependency during local offline coding and `npm run test:backend` / `npm run test:all` isolated test runs.
