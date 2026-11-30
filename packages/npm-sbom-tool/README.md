# npm-sbom-tool

Deterministic npm Software Bill of Materials (SBOM) generator, CycloneDX 1.7 validator, OSV.dev vulnerability checker, anomaly detector, and dependency diff analyzer.

Provides both:
- **CLI binaries**: `npm-sbom-tool` and `sbom-tool`
- **ESM programmatic API** for Node.js (`>= 18.0.0`)

---

## Installation

### Global CLI usage

```bash
npm install -g npm-sbom-tool
sbom-tool --help
```

### Zero-install via npx

```bash
npx npm-sbom-tool scan ./my-npm-project
```

### Local dependency (CLI or programmatic API)

```bash
npm install npm-sbom-tool
```

---

## CLI Commands

### `scan <path>`
Scans an npm project directory (`package.json` + `package-lock.json` v2/v3, including npm workspaces), builds a CycloneDX 1.7 SBOM, and runs requested analyses.

```bash
sbom-tool scan .
sbom-tool scan ./my-project --vulnerabilities
sbom-tool scan ./my-project --anomalies
sbom-tool scan ./my-project --full --output-dir ./sbom-report
sbom-tool scan ./my-project --previous-sbom ./prev.cdx.json --json
```

### `sbom <path>`
Generates a validated CycloneDX 1.7 JSON SBOM document.

```bash
sbom-tool sbom .
sbom-tool sbom ./my-project --output ./sbom.cdx.json
sbom-tool sbom ./my-project --json
```

### `audit <path>`
Runs vulnerability and anomaly analysis on a project. When neither `--vuln` nor `--anomaly` is specified, both analyses run by default.

```bash
sbom-tool audit .
sbom-tool audit ./my-project --vuln
sbom-tool audit ./my-project --anomaly --json
sbom-tool audit ./my-project --previous-sbom ./prev.cdx.json --output ./audit-report.json
```

---

## Options & Flags

| Option | Commands | Description |
| :--- | :--- | :--- |
| `--json` | `scan`, `sbom`, `audit` | Output structured JSON directly to stdout. |
| `--full` | `scan` | Perform complete scan (SBOM, validation, vulnerabilities, anomalies, and optional comparison). |
| `--vulnerabilities`, `-v` | `scan` | Query live OSV.dev API and match affected version ranges (SemVer 2.0.0). |
| `--vuln`, `-v` | `audit` | Run vulnerability analysis explicitly. |
| `--anomalies`, `--anomaly`, `-a` | `scan`, `audit` | Run all 13 metadata, integrity, PURL, and dependency graph checks. |
| `--previous-sbom <path>` | `scan`, `audit` | Compare against a previous CycloneDX SBOM JSON file. |
| `--output`, `-o <path>` | `scan`, `sbom`, `audit` | Write output JSON to a file (or output directory with `scan --full`). |
| `--output-dir <path>` | `scan` | Write multi-file bundle: `sbom.json`, `vulnerabilities.json`, `anomalies.json`, `report.json`. |
| `--version`, `-V` | top-level | Show CLI version (`-v` also works when passed standalone). |
| `--help`, `-h` | all | Show command usage and options. |

### Exit Codes

- `0` — Scan completed cleanly (including `partial` discovery mode when lockfile is absent on `scan`).
- `1` — Failed scan, invalid project/lockfile (e.g. lockfile v1 / Yarn / pnpm), or invalid CLI usage.

---

## Programmatic Usage (ESM)

```js
import generateSbom, {
  executeScan,
  executeSbom,
  executeAudit,
  scanProject,
  generateReport,
  compareInventories,
  validateStructure,
  validateAgainstSchema,
} from 'npm-sbom-tool';

const sbomResult = await generateSbom('./path/to/npm-project');
console.log(sbomResult.bom.specVersion); // "1.7"
console.log(validateStructure(sbomResult.bom).valid); // true

const fullScan = await executeScan('./path/to/npm-project', { full: true });
const report = generateReport(fullScan);
```

---

## License

MIT
