import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distEngineDir = path.resolve(__dirname, '..', 'dist-engine');

fs.rmSync(distEngineDir, { recursive: true, force: true });
