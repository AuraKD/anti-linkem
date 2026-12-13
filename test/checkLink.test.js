import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkLink } from '../src/index.js';
import { checkSafeBrowsing } from '../src/checks/safeBrowsing.js';
import { registrableDomain, parseLink } from '../src/url.js';
import { editDistance } from '../src/checks/lookalike.js';

const offline = { safeBrowsing: false };
const verdict = async (link) => (await checkLink(link, offline)).verdict;
const ids = async (link) => (await checkLink(link, offline)).findings.map((f) => f.id);

test('IP grabbers are dangerous, including disguise domains and subdomains', async () => {
  assert.equal(await verdict('https://grabify.link/ABC123'), 'dangerous');
  assert.equal(await verdict('iplogger.org/2abc'), 'dangerous');
  assert.equal(await verdict('https://headshot.monster/xyz'), 'dangerous');
  assert.equal(await verdict('https://www.yip.su/abc'), 'dangerous');
  assert.ok((await ids('https://grabify.link/x')).includes('ip-logger'));
});

test('real gaming sites are not flagged', async () => {
  for (const link of [
    'https://steamcommunity.com/tradeoffer/new/?partner=1',
    'https://store.steampowered.com/app/730',
    'https://discord.com/channels/@me',
    'https://discord.gift/abcdef',
    'https://www.epicgames.com/store',
    'https://www.minecraft.net/en-us',
    'https://www.roblox.com/games',
    'https://playvalorant.com',
  ]) {
    assert.equal(await verdict(link), 'safe', link);
  }
});

test('ordinary sites are safe', async () => {
  for (const link of ['https://www.google.com', 'https://github.com/AuraKD', 'https://www.bbc.co.uk/news', 'https://youtube.com/watch?v=dQw4w9WgXcQ']) {
    assert.equal(await verdict(link), 'safe', link);
  }
});

test('fake Steam and Discord sites are dangerous', async () => {
  assert.equal(await verdict('https://steamcommunity.ru/tradeoffer'), 'dangerous');
  assert.equal(await verdict('https://steamcommunlty.com/login'), 'dangerous');
  assert.equal(await verdict('https://stearncommunity.com'), 'dangerous');
  assert.equal(await verdict('https://dlscord.com/nitro'), 'dangerous');
  assert.equal(await verdict('https://discorcl.gift/abc'), 'dangerous');
  assert.equal(await verdict('https://discord-nitro.gift/claim'), 'dangerous');
  assert.equal(await verdict('https://free-steam-skins.xyz'), 'dangerous');
  assert.equal(await verdict('https://steamcommunity.com.trade-offer.ru/id/x'), 'dangerous');
});

test('risky downloads, raw IPs and odd schemes are caught', async () => {
  assert.equal(await verdict('https://example.org/files/aimbot-v2.exe'), 'suspicious');
  assert.equal(await verdict('http://45.13.22.9/login'), 'suspicious');
  assert.equal(await verdict('javascript:alert(1)'), 'dangerous');
  assert.equal(await verdict('https://user@evil.example/'), 'suspicious');
  assert.equal(await verdict('https://xn--dscord-3ve.com'), 'suspicious');
});

test('shorteners are noted but not blocked yet', async () => {
  const result = await checkLink('https://bit.ly/3abc', offline);
  assert.equal(result.verdict, 'safe');
  assert.ok(result.findings.some((f) => f.id === 'shortener'));
});

test('garbage input is handled', async () => {
  assert.equal(await verdict(''), 'suspicious');
  assert.equal(await verdict('not a link at all'), 'suspicious');
});

test('Safe Browsing: a match makes the link dangerous', async () => {
  const fakeFetch = async (url) => {
    assert.match(String(url), /v5\/urls:search\?urls=.+&key=test-key/);
    return { ok: true, json: async () => ({ threats: [{ url: 'https://bad.example/', threatTypes: ['SOCIAL_ENGINEERING'] }] }) };
  };
  const result = await checkLink('https://bad.example/', { apiKey: 'test-key', fetchImpl: fakeFetch });
  assert.equal(result.verdict, 'dangerous');
  assert.match(result.findings.at(-1).message, /phishing/);
});

test('Safe Browsing: no key, errors and timeouts never crash', async () => {
  assert.equal((await checkSafeBrowsing('https://x.example', { apiKey: '' }))[0].id, 'safe-browsing-skipped');
  const failing = async () => { throw Object.assign(new Error('boom'), { name: 'TypeError' }); };
  assert.equal((await checkSafeBrowsing('https://x.example', { apiKey: 'k', fetchImpl: failing }))[0].id, 'safe-browsing-error');
  const forbidden = async () => ({ ok: false, status: 403 });
  assert.equal((await checkSafeBrowsing('https://x.example', { apiKey: 'k', fetchImpl: forbidden }))[0].id, 'safe-browsing-error');
  const clean = async () => ({ ok: true, json: async () => ({ threats: [] }) });
  assert.deepEqual(await checkSafeBrowsing('https://x.example', { apiKey: 'k', fetchImpl: clean }), []);
});

test('helpers', () => {
  assert.equal(registrableDomain('steamcommunity.com.trade-offer.ru'), 'trade-offer.ru');
  assert.equal(registrableDomain('news.bbc.co.uk'), 'bbc.co.uk');
  assert.equal(parseLink('grabify.link/abc').hostname, 'grabify.link');
  assert.equal(parseLink('example.com:8080/x').port, '8080');
  assert.equal(editDistance('kitten', 'sitting'), 3);
});
