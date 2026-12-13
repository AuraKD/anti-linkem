// Sandbox tests run against a tiny local website, never the real internet.
// They need Chromium: run `npx playwright install chromium` once, or set CHROMIUM_PATH.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { fullCheck, looksLikeOneTimeLink } from '../server/scan.js';
import { getBrowser, closeBrowser } from '../server/sandbox.js';
import { isPrivateAddress, isPublicHost } from '../server/networkGuard.js';
import { createApp } from '../server/server.js';

let site;
let base;
let browserReady = false;

const PAGES = {
  '/start': (res) => { res.writeHead(302, { location: '/hop' }); res.end(); },
  '/hop': (res) => { res.writeHead(301, { location: '/meta' }); res.end(); },
  '/meta': (res) => html(res, '<meta http-equiv="refresh" content="0; url=/script">'),
  '/script': (res) => html(res, '<script>location.href = "/login"</script>'),
  '/login': (res) => html(res, '<title>Sign in</title><form action="/steal"><input type="password"></form>'),
  '/plain': (res) => html(res, '<title>Hello</title><h1>Just a page</h1>'),
  '/get-cheat': (res) => { res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="aimbot.exe"' }); res.end('MZ'); },
};

function html(res, body) {
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(`<!doctype html><html><head></head><body>${body}</body></html>`);
}

before(async () => {
  site = createServer((req, res) => (PAGES[req.url] ?? ((r) => { r.writeHead(404); r.end(); }))(res));
  await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${site.address().port}`;
  try {
    await getBrowser();
    browserReady = true;
  } catch (error) {
    console.warn(`Skipping sandbox tests: Chromium not available (${error.message.split('\n')[0]})`);
  }
});

after(async () => {
  await closeBrowser();
  site.close();
});

const local = { allowPrivate: true, safeBrowsing: false, sandbox: { settleMs: 800 } };

test('follows server, meta-refresh and script redirects to the end', async (t) => {
  if (!browserReady) return t.skip('no Chromium');
  const result = await fullCheck(`${base}/start`, local);
  assert.equal(result.sandbox, 'done');
  assert.deepEqual(result.chain.map((hop) => new URL(hop.url).pathname), ['/start', '/hop', '/meta', '/script', '/login']);
  assert.equal(result.chain[1].how, 'server redirect');
  assert.equal(result.chain[3].how, 'page redirect');
  assert.equal(new URL(result.finalUrl).pathname, '/login');
  assert.equal(result.page.hasPasswordField, true);
  assert.ok(result.screenshot && result.screenshot.length > 1000, 'has a screenshot');
});

test('blocks downloads and warns about risky files', async (t) => {
  if (!browserReady) return t.skip('no Chromium');
  const result = await fullCheck(`${base}/get-cheat`, local);
  assert.equal(result.verdict, 'suspicious');
  const download = result.findings.find((f) => f.id === 'download');
  assert.ok(download, 'download was noticed');
  assert.match(download.message, /aimbot\.exe/);
});

test('a plain page comes back clean', async (t) => {
  if (!browserReady) return t.skip('no Chromium');
  const result = await fullCheck(`${base}/plain`, local);
  assert.equal(result.page.title, 'Hello');
  assert.equal(result.chain.length, 1);
  assert.ok(!result.findings.some((f) => f.severity === 'danger'));
});

test('refuses to open private network addresses', async () => {
  const result = await fullCheck(`${base}/plain`, { safeBrowsing: false });
  assert.equal(result.sandbox, 'skipped');
  assert.ok(result.findings.some((f) => f.id === 'private-address'));
});

test('known grabbers are never opened', async () => {
  const result = await fullCheck('https://grabify.link/abc', { safeBrowsing: false });
  assert.equal(result.verdict, 'dangerous');
  assert.equal(result.sandbox, 'skipped');
});

test('one-time links are not opened', async () => {
  assert.equal(looksLikeOneTimeLink(new URL('https://example.com/reset-password?token=abc')), true);
  assert.equal(looksLikeOneTimeLink(new URL('https://example.com/news/today')), false);
});

test('network guard', async () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.0.10', '172.20.0.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.equal(isPrivateAddress(ip), false, ip);
  assert.equal(await isPublicHost('localhost'), false);
  const fakeLookup = async () => [{ address: '10.0.0.5' }];
  assert.equal(await isPublicHost('sneaky.example', { lookupImpl: fakeLookup }), false);
});

test('server: /check returns the result and validates input', async () => {
  const app = createApp({ check: async (url) => ({ url, verdict: 'safe', findings: [] }) });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  try {
    const ok = await fetch(`${url}/check`, { method: 'POST', body: JSON.stringify({ url: 'https://example.com' }) });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).verdict, 'safe');
    const bad = await fetch(`${url}/check`, { method: 'POST', body: '{"nope":1}' });
    assert.equal(bad.status, 400);
    assert.equal((await fetch(`${url}/health`)).status, 200);
  } finally {
    app.close();
  }
});
