import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = process.env.PORT ? Number(process.env.PORT) : 3000;
const HOST = (process.env.HOST || '127.0.0.1').trim() || '127.0.0.1';
const API_BASE_URL = (process.env.API_BASE_URL || '').trim();

let configuredApiOrigin = '';
if (API_BASE_URL) {
  const parsed = new URL(API_BASE_URL);
  if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
    configuredApiOrigin = parsed.origin;
  }
}

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.ico': 'image/x-icon',
};

const BLOCKED_ROOT_FILES = new Set(['/serve.js', '/package.json']);

const server = http.createServer((req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
    return;
  }

  let decodedPath;
  try {
    decodedPath = decodeURIComponent((req.url || '/').split('?')[0]);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad Request');
    return;
  }

  if (decodedPath === '/' || decodedPath === '') {
    decodedPath = '/index.html';
  }

  if (
    decodedPath.includes('\0') ||
    decodedPath.includes('..') ||
    decodedPath.includes('\\') ||
    /(?:^|\/)\./.test(decodedPath) ||
    BLOCKED_ROOT_FILES.has(decodedPath) ||
    decodedPath.startsWith('/scripts/')
  ) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }

  const resolvedRoot = path.resolve(__dirname);
  const filePath = path.resolve(resolvedRoot, '.' + decodedPath);
  if (filePath !== resolvedRoot && !filePath.startsWith(resolvedRoot + path.sep)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = mimeTypes[ext] || 'application/octet-stream';
    const cacheControl = ext === '.html' ? 'no-cache' : 'public, max-age=3600';

    if (ext === '.html' && configuredApiOrigin) {
      fs.readFile(filePath, 'utf8', (readErr, html) => {
        if (readErr) {
          res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Internal Server Error');
          return;
        }
        const injected = html.replace(
          /<meta\s+name="sbom-api-url"\s+content="[^"]*"\s*\/?>/i,
          `<meta name="sbom-api-url" content="${configuredApiOrigin}">`
        );
        res.writeHead(200, {
          'Content-Type': contentType,
          'Cache-Control': cacheControl,
        });
        if (req.method === 'HEAD') {
          res.end();
        } else {
          res.end(injected);
        }
      });
      return;
    }

    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': cacheControl,
    });

    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    fs.createReadStream(filePath).pipe(res);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Agentic SBOM Frontend running at: http://${HOST}:${PORT}/`);
});

const shutdown = () => {
  server.close(() => process.exit(0));
  server.closeIdleConnections?.();
};
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
