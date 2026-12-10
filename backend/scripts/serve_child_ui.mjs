#!/usr/bin/env node
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

function parseArgs(argv) {
  const result = {
    port: Number.parseInt(process.env.OGK_CHILD_UI_PORT || '3000', 10) || 3000,
    dist: path.join(REPO_ROOT, 'dist'),
    config: process.env.OGK_CHILD_UI_CONFIG || '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--port' && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
        result.port = parsed;
      }
    } else if (arg === '--dist' && argv[i + 1]) {
      result.dist = path.resolve(argv[++i]);
    } else if (arg === '--config' && argv[i + 1]) {
      result.config = path.resolve(argv[++i]);
    }
  }
  return result;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

function loadRuntimeConfig(configPath) {
  let fileCfg = {};
  if (configPath && fs.existsSync(configPath)) {
    try {
      const raw = fs.readFileSync(configPath, 'utf8').replace(/^\uFEFF/, '');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        fileCfg = parsed;
      }
    } catch {
      // ignore malformed runtime config and fall back to env
    }
  }

  const agentPort =
    Number.parseInt(String(fileCfg.agentPort ?? process.env.OGK_AGENT_PORT ?? '17890'), 10) ||
    17890;

  return {
    agentPort,
    localToken: String(fileCfg.localToken ?? process.env.OGK_LOCAL_TOKEN ?? ''),
    serverUrl: String(fileCfg.serverUrl ?? process.env.OGK_AGENT_SERVER_URL ?? ''),
    useMock: false,
    defaultMode: fileCfg.defaultMode === 'parent' ? 'parent' : 'child',
  };
}

function renderInjectedIndex(indexHtml, configObj) {
  const safeJson = JSON.stringify(configObj).replace(/</g, '\\u003c');
  const scriptTag = `<script>window.__OGK_CONFIG__ = ${safeJson};</script>`;
  if (indexHtml.includes('</head>')) {
    return indexHtml.replace('</head>', `  ${scriptTag}\n  </head>`);
  }
  return `${scriptTag}\n${indexHtml}`;
}

const opts = parseArgs(process.argv.slice(2));
const distDir = path.resolve(opts.dist);
const indexPath = path.join(distDir, 'index.html');

if (!fs.existsSync(indexPath)) {
  console.error(`[OGK-Child-UI] Khong tim thay file build tai: ${indexPath}`);
  process.exit(1);
}

const server = http.createServer((req, res) => {
  const method = (req.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
    return;
  }

  let pathname = '/';
  try {
    const parsedUrl = new URL(req.url || '/', `http://127.0.0.1:${opts.port}`);
    pathname = decodeURIComponent(parsedUrl.pathname);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad Request');
    return;
  }

  if (pathname === '/healthz') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(JSON.stringify({ ok: true, service: 'ogk-child-ui', port: opts.port }));
    return;
  }

  const relativePath = pathname.replace(/^\/+/, '');
  const candidate = path.resolve(distDir, relativePath || 'index.html');
  const insideDist =
    candidate === distDir || candidate.startsWith(`${distDir}${path.sep}`);

  if (!insideDist) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  let fileToServe = candidate;
  if (
    pathname === '/' ||
    !fs.existsSync(fileToServe) ||
    fs.statSync(fileToServe).isDirectory()
  ) {
    // Only return SPA fallback when no static asset extension or missing path
    fileToServe = indexPath;
  }

  if (fileToServe === indexPath) {
    try {
      const html = fs.readFileSync(indexPath, 'utf8');
      const injected = renderInjectedIndex(html, loadRuntimeConfig(opts.config));
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(injected);
      }
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(String(err));
    }
    return;
  }

  const ext = path.extname(fileToServe).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const cacheControl = ext === '.html' ? 'no-store' : 'public, max-age=3600';

  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': cacheControl,
  });
  if (method === 'HEAD') {
    res.end();
    return;
  }
  fs.createReadStream(fileToServe).pipe(res);
});

server.listen(opts.port, '127.0.0.1', () => {
  console.log(
    `[OGK-Child-UI] Dang phuc vu giao dien Tre tai http://localhost:${opts.port}/?mode=agent (dist=${distDir})`
  );
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
