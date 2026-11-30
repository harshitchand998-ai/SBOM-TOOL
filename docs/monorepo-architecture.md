# Monorepo Architecture

`npm-sbom-tool` is organized as an **npm workspaces** monorepo that keeps the reusable SBOM engine, publishable CLI/library package, Express/PostgreSQL backend, and static Vanilla UI cleanly decoupled in one Git repository.

---

## Repository Layout

```text
sbom-tool/
├── apps/
│   ├── frontend/              # @sbom-tool/frontend — HTML5, CSS3 & Vanilla JS UI + serve.js
│   └── backend/               # @sbom-tool/backend  — Express 5 + PostgreSQL API + migrations
├── packages/
│   ├── sbom-engine/           # @sbom-tool/engine   — Core SBOM scanner, CycloneDX 1.7, OSV, anomalies, diff
│   └── npm-sbom-tool/         # npm-sbom-tool      — Publishable CLI (`sbom-tool`, `npm-sbom-tool`) & ESM API
├── docs/
│   └── monorepo-architecture.md
├── .env                       # Local secrets/Postgres config (gitignored; loaded from repo root)
├── .env.example               # Template environment configuration
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
└── package.json               # Root workspace orchestrator (private: true)
```

---

## Package Boundaries & Dependency Graph

```text
apps/backend (@sbom-tool/backend)
  ├── imports @sbom-tool/engine (via npm workspace symlink)
  └── serves apps/frontend/ static assets in unified HTTP server mode

packages/npm-sbom-tool (npm-sbom-tool — publishable to npm)
  ├── dev/workspace: resolves @sbom-tool/engine from workspace node_modules
  └── npm pack / publish: prepack stages dist-engine/ from ../sbom-engine/src

packages/sbom-engine (@sbom-tool/engine)
  ├── owns scanning, workspace discovery, CycloneDX 1.7, validator, OSV client,
  │   vulnerability matching/findings, 13 anomaly rules, comparison & reporting
  ├── owns test fixtures (fixtures/) & engine specs (docs/)
  └── runtime dependencies: ajv, ajv-formats (only used for optional schema validation)
```

### Why `npm-sbom-tool` Uses Prepack Staging (`dist-engine/`)

Until `@sbom-tool/engine` is published as an independent scoped package on npm, listing `"@sbom-tool/engine": "*"` directly inside `packages/npm-sbom-tool/package.json` would break external installation (`npm install -g npm-sbom-tool` or `npx npm-sbom-tool`) because npm could not resolve an unpublished workspace package.

To avoid duplicating engine source code inside Git while keeping `npm-sbom-tool` 100% installable standalone:

1. `packages/npm-sbom-tool/src/engine-loader.js` checks for `../dist-engine/index.js` first and falls back to `@sbom-tool/engine` inside the monorepo.
2. On `npm pack` or `npm publish`, `scripts/sync-engine.mjs` (`prepack`) copies `packages/sbom-engine/src/*` into `packages/npm-sbom-tool/dist-engine/`.
3. `packages/npm-sbom-tool/.npmignore` ensures `dist-engine/` is included in the tarball while `test/` and `scripts/` are omitted.
4. `scripts/clean-engine.mjs` (`postpack`) removes `dist-engine/` immediately after tarball generation, and `/packages/npm-sbom-tool/dist-engine/` is ignored in `.gitignore`.

The packed tarball (`npm-sbom-tool-0.1.0.tgz`) contains only `bin/`, `src/`, `dist-engine/`, `README.md`, `LICENSE`, and `package.json`, with only `ajv` and `ajv-formats` as external dependencies — zero `apps/frontend`, `apps/backend`, `.env`, SQL files, or test fixtures.

---

## Configuration & Database Ownership

- **Root `.env`**: Loaded automatically from `PROJECT_ROOT` (`<repo>/.env`) by `apps/backend/config/env.js`. Never committed to Git.
- **PostgreSQL Migrations**: Managed explicitly by `apps/backend/database/migrate.js` with PostgreSQL advisory locking (`pg_advisory_lock`) and `schema_migrations` tracking across `001_initial_auth.sql`, `002_projects_scans.sql`, and `003_scan_comparisons.sql`.
- **Static Serving**: In full-stack mode (`npm start`), `apps/backend/app.js` serves `apps/frontend/` directly with path-traversal guards and blocks access to `serve.js`, dotfiles, or paths outside `apps/frontend/`.
