import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const frontendDir = path.resolve(__dirname, '..');

const rawApiUrl = (process.env.API_BASE_URL ?? process.env.PUBLIC_API_URL ?? '').trim();
let normalizedOrigin = '';

if (rawApiUrl) {
  const parsed = new URL(rawApiUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid API_BASE_URL "${rawApiUrl}": expected http:// or https://`);
  }
  normalizedOrigin = parsed.origin;
}

const htmlFiles = ['index.html', 'login.html', 'dashboard.html', 'about.html'];
const metaRegex = /<meta\s+name="sbom-api-url"\s+content="[^"]*"\s*\/?>/i;

for (const file of htmlFiles) {
  const fullPath = path.join(frontendDir, file);
  if (!fs.existsSync(fullPath)) continue;
  const original = fs.readFileSync(fullPath, 'utf8');
  if (!metaRegex.test(original)) continue;
  const updated = original.replace(metaRegex, `<meta name="sbom-api-url" content="${normalizedOrigin}">`);
  if (updated !== original) {
    fs.writeFileSync(fullPath, updated, 'utf8');
  }
}

console.log(
  normalizedOrigin
    ? `Configured static frontend API base URL: ${normalizedOrigin}`
    : 'Configured static frontend for unified same-origin API routing (empty sbom-api-url).'
);
