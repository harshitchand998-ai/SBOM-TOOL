import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, '..');
const engineSrcDir = path.resolve(pkgRoot, '..', 'sbom-engine', 'src');
const distEngineDir = path.join(pkgRoot, 'dist-engine');

if (!fs.existsSync(engineSrcDir)) {
  throw new Error(`Cannot stage dist-engine for packaging: missing source directory ${engineSrcDir}`);
}

fs.rmSync(distEngineDir, { recursive: true, force: true });
fs.cpSync(engineSrcDir, distEngineDir, { recursive: true });
