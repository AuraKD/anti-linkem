import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { request } from 'node:http';
import '../extension/links.js';
import { startBrowserLink, EXTENSION_IDS, PORT } from '../app/browserLink.js';

const { linkToCheck } = globalThis.AntiLinkemLinks;
const YOUTUBE = 'https://www.youtube.com/watch?v=abc';

test('links to other sites are checked, links within a site are not', () => {
  assert.equal(linkToCheck('https://example.com/a', YOUTUBE), 'https://example.com/a');
  assert.equal(linkToCheck('https://www.youtube.com/watch?v=def', YOUTUBE), null);
  assert.equal(linkToCheck('https://old.reddit.com/r/x', 'https://www.reddit.com/'), null);
  assert.equal(linkToCheck('https://evil.co.uk/', 'https://nice.co.uk/'), 'https://evil.co.uk/');
  assert.equal(linkToCheck('https://youtube.com.evil.example/', YOUTUBE), 'https://youtube.com.evil.example/');
  assert.equal(linkToCheck('mailto:a@example.com', YOUTUBE), null);
  assert.equal(linkToCheck('javascript:void 0', YOUTUBE), null);
});

test('other people’s pages on a shared host are checked', () => {
  assert.equal(linkToCheck('https://bad.github.io/', 'https://good.github.io/'), 'https://bad.github.io/');
  assert.equal(linkToCheck('https://sites.google.com/view/x', 'https://www.google.com/search?q=x'), 'https://sites.google.com/view/x');
});

test('wrapped links are checked by their real destination', () => {
  const target = 'https://grabify.link/abc?x=1&y=2';
  const wrapped = encodeURIComponent(target);
  assert.equal(linkToCheck(`https://www.youtube.com/redirect?event=video_description&redir_token=t&q=${wrapped}&v=abc`, YOUTUBE), target);
  assert.equal(linkToCheck(`https://www.google.com/url?sa=t&url=${wrapped}`, 'https://www.google.com/search?q=x'), target);
  assert.equal(linkToCheck(`https://steamcommunity.com/linkfilter/?u=${wrapped}`, 'https://steamcommunity.com/id/x'), target);
  assert.equal(linkToCheck(`https://www.bing.com/ck/a?p=1&u=a1${Buffer.from(target).toString('base64url')}&ntb=1`, 'https://www.bing.com/search?q=x'), target);
  const nested = `https://www.google.com/url?q=${encodeURIComponent(`https://www.youtube.com/redirect?q=${wrapped}`)}`;
  assert.equal(linkToCheck(nested, 'https://example.com/'), target);
  // wrapped links back to the same site need no check
  assert.equal(linkToCheck('https://www.youtube.com/redirect?q=https%3A%2F%2Fwww.youtube.com%2Fpremium', YOUTUBE), null);
});

test('the app accepts exactly the extension in this repository', () => {
  const manifest = JSON.parse(readFileSync(new URL('../extension/manifest.json', import.meta.url), 'utf8'));
  const hash = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32);
  const id = [...hash].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');
  assert.ok(EXTENSION_IDS.has(id));
  assert.ok(manifest.host_permissions.includes(`http://127.0.0.1:${PORT}/*`));
  assert.match(readFileSync(new URL('../extension/background.js', import.meta.url), 'utf8'), new RegExp(`127\\.0\\.0\\.1:${PORT}'`));
});

async function withApp(onLink, run) {
  const server = startBrowserLink({ onLink, version: '1.2.3', port: 0, holdMs: 50 });
  await once(server, 'listening');
  const ask = (path, body, origin = `chrome-extension://${[...EXTENSION_IDS][0]}`, method = 'POST') =>
    new Promise((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port: server.address().port, path, method, headers: origin ? { origin } : {} }, async (res) => {
        let text = '';
        for await (const chunk of res) text += chunk;
        resolve({ code: res.statusCode, ...JSON.parse(text) });
      });
      req.on('error', reject);
      req.end(method === 'POST' ? JSON.stringify(body) : undefined);
    });
  try {
    await run(ask);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test('websites and other extensions can’t talk to the app', async () => {
  let asked = 0;
  await withApp(() => (asked += 1), async (ask) => {
    for (const origin of [null, 'null', 'https://evil.example', `chrome-extension://${'a'.repeat(32)}`]) {
      assert.equal((await ask('/check', { link: 'https://example.com/' }, origin)).code, 403);
    }
    assert.equal((await ask('/check', null, undefined, 'GET')).code, 403);
    assert.equal((await ask('/check', { link: 'file:///C:/x.exe' })).code, 400);
    assert.equal((await ask('/check', { link: `https://example.com/${'a'.repeat(30_000)}` }).catch(() => ({ code: 400 }))).code, 400);
  });
  assert.equal(asked, 0);
});

test('a safe link opens, a risky one waits for the user', async () => {
  let question;
  await withApp((_link, q) => (question = q), async (ask) => {
    const first = await ask('/check', { link: 'https://example.com/' });
    assert.equal(first.status, 'waiting');
    assert.equal((await ask('/wait', first)).status, 'waiting'); // nothing yet, ask again
    const safe = ask('/wait', first);
    setTimeout(() => question.open('https://example.com/'), 10);
    assert.deepEqual(await safe, { code: 200, status: 'open', url: 'https://example.com/', version: '1.2.3' });

    const second = await ask('/check', { link: 'https://grabify.link/x' });
    question.setStage('block');
    const stopped = await ask('/wait', second);
    assert.equal(stopped.stage, 'block');
    question.close();
    assert.equal((await ask('/wait', stopped)).status, 'closed');
    assert.equal(question.open('https://grabify.link/x'), false, 'already answered');
    assert.equal((await ask('/wait', { id: 'nope' })).status, 'closed');
  });
});
