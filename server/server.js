// Anti-Linkem checking server.
//   POST /check  { "url": "https://..." }  -> verdict, findings, redirect chain, screenshot
//   GET  /health                           -> { ok: true }
//
// Settings (environment variables):
//   PORT                      default 8787
//   GOOGLE_SAFE_BROWSING_KEY  enables the Google lookup
//   ANTI_LINKEM_TOKEN         if set, clients must send "Authorization: Bearer <token>"
//   MAX_CONCURRENT_SCANS      default 3
//   CHROMIUM_PATH / CHROMIUM_SANDBOX  see sandbox.js

import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { fullCheck } from './scan.js';
import { closeBrowser } from './sandbox.js';

const PORT = Number(process.env.PORT ?? 8787);
const TOKEN = process.env.ANTI_LINKEM_TOKEN || null;
const MAX_CONCURRENT = Number(process.env.MAX_CONCURRENT_SCANS ?? 3);
const CACHE_MS = 10 * 60 * 1000; // results are kept in memory only, for 10 minutes
const RATE_LIMIT = 30; // requests per client per minute

const cache = new Map();
const rate = new Map();
let running = 0;

// Forget old cache entries and rate counters so memory doesn't grow forever.
setInterval(() => {
  const now = Date.now();
  for (const [url, hit] of cache) if (now - hit.at >= CACHE_MS) cache.delete(url);
  for (const [ip, times] of rate) if (times.every((time) => now - time >= 60_000)) rate.delete(ip);
}, 60_000).unref();

function send(res, status, body) {
  const json = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(json), 'cache-control': 'no-store' });
  res.end(json);
}

function rateLimited(clientIp) {
  const now = Date.now();
  const recent = (rate.get(clientIp) ?? []).filter((time) => now - time < 60_000);
  recent.push(now);
  rate.set(clientIp, recent);
  return recent.length > RATE_LIMIT;
}

async function readJson(req, limitBytes = 4096) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limitBytes) throw Object.assign(new Error('Request too large'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  } catch {
    throw Object.assign(new Error('Body must be JSON'), { status: 400 });
  }
}

function fromCache(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.result;
  cache.delete(url);
  return null;
}

export function createApp({ check = fullCheck } = {}) {
  return createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
      if (req.method !== 'POST' || req.url !== '/check') return send(res, 404, { error: 'Not found' });

      if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) return send(res, 401, { error: 'Unauthorized' });
      if (rateLimited(req.socket.remoteAddress ?? 'unknown')) return send(res, 429, { error: 'Too many checks, slow down' });

      const body = await readJson(req);
      if (typeof body.url !== 'string' || body.url.length > 2048) return send(res, 400, { error: 'Send { "url": "..." }' });

      const cached = fromCache(body.url);
      if (cached) return send(res, 200, { ...cached, cached: true });

      if (running >= MAX_CONCURRENT) return send(res, 503, { error: 'Busy, try again in a moment' });
      running += 1;
      try {
        const result = await check(body.url);
        cache.set(body.url, { at: Date.now(), result });
        return send(res, 200, result);
      } finally {
        running -= 1;
      }
    } catch (error) {
      return send(res, error.status ?? 500, { error: error.status ? error.message : 'Check failed' });
    }
  });
}

// Start listening when run directly (node server/server.js).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createApp();
  server.listen(PORT, () => console.log(`Anti-Linkem server listening on port ${PORT}`));
  const shutdown = async () => {
    server.close();
    await closeBrowser();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
