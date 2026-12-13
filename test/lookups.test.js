import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkLink } from '../src/index.js';
import { urlId, judgeStats, lookupReports, reportFindings, submitScan, waitForScan } from '../src/checks/virustotal.js';
import { buildThreatData, parseUrlFeed, compileRules } from '../src/checks/feeds.js';
import { readFileSync } from 'node:fs';

const json = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });

test('VirusTotal: url id and judging', () => {
  assert.equal(urlId('http://www.virustotal.com/'), 'aHR0cDovL3d3dy52aXJ1c3RvdGFsLmNvbS8');
  assert.equal(judgeStats({ malicious: 5 }), 'dangerous');
  assert.equal(judgeStats({ malicious: 1 }), 'suspicious');
  assert.equal(judgeStats({ harmless: 60, undetected: 10 }), 'clean');
});

test('VirusTotal: unknown link and site', async () => {
  const fetchImpl = async () => json(404, {});
  const reports = await lookupReports('https://brand-new.example/x', 'k', { fetchImpl });
  assert.equal(reports.known, false);
  assert.deepEqual(reportFindings(reports), []);
});

test('VirusTotal: known bad link', async () => {
  const fetchImpl = async (url, init) => {
    assert.equal(init.headers['x-apikey'], 'k');
    if (url.includes('/urls/')) return json(200, { data: { attributes: { last_analysis_stats: { malicious: 7, harmless: 50, undetected: 10 } } } });
    return json(200, { data: { attributes: { last_analysis_stats: { malicious: 0, harmless: 0, undetected: 0 } } } });
  };
  const reports = await lookupReports('https://bad.example/', 'k', { fetchImpl });
  assert.equal(reports.known, true);
  assert.equal(reports.domain, null, 'a domain with no results does not count');
  const [finding] = reportFindings(reports);
  assert.equal(finding.severity, 'danger');
  assert.match(finding.message, /7 of 67/);
});

test('VirusTotal: rate limit and bad key are reported clearly', async () => {
  await assert.rejects(lookupReports('https://x.example/', 'k', { fetchImpl: async () => json(429, {}) }), /limit/);
  await assert.rejects(lookupReports('https://x.example/', 'k', { fetchImpl: async () => json(401, {}) }), /key/);
});

test('VirusTotal: scan on request, then wait for the result', async () => {
  let polls = 0;
  const fetchImpl = async (url, init) => {
    if (init.method === 'POST') {
      assert.equal(init.body, 'url=https%3A%2F%2Fnew.example%2F');
      return json(200, { data: { id: 'u-123' } });
    }
    polls += 1;
    return json(200, { data: { attributes: polls < 2 ? { status: 'queued' } : { status: 'completed', stats: { malicious: 3, harmless: 40 } } } });
  };
  const id = await submitScan('https://new.example/', 'k', { fetchImpl });
  assert.equal(id, 'u-123');
  const result = await waitForScan(id, 'k', { fetchImpl, sleep: async () => {}, intervalMs: 0 });
  assert.equal(result.done, true);
  assert.equal(result.report.judgement, 'dangerous');
});

test('feeds: OpenPhish links and blocklist domains are caught', async () => {
  const feed = parseUrlFeed('# comment\nhttps://Phish.example/login/\n\nnot a url\n');
  const threatData = buildThreatData({ rules: { domains: [{ domain: 'new-grabber.example', reason: 'Reported by users.' }] }, feeds: { openphish: feed } });
  const phish = await checkLink('https://phish.example/login', { safeBrowsing: false, threatData });
  assert.equal(phish.verdict, 'dangerous');
  assert.ok(phish.findings.some((f) => f.id === 'feed-openphish'));
  const grabber = await checkLink('https://x.new-grabber.example/abc', { safeBrowsing: false, threatData });
  assert.equal(grabber.verdict, 'dangerous');
});

test('rules.json: the shipped patterns load and catch new scam kinds', async () => {
  const rules = JSON.parse(readFileSync(new URL('../data/rules.json', import.meta.url), 'utf8'));
  const compiled = compileRules(rules);
  assert.equal(compiled.patterns.length, rules.patterns.length, 'every shipped pattern compiles');
  const threatData = buildThreatData({ rules });
  const verdict = async (link) => (await checkLink(link, { safeBrowsing: false, threatData })).verdict;
  assert.equal(await verdict('https://claim-nitro-now.xyz'), 'dangerous');
  assert.equal(await verdict('https://cs2-steam-trade.net/offer'), 'dangerous');
  assert.equal(await verdict('https://valorantdrops.top'), 'suspicious');
  assert.equal(await verdict('https://steamcommunity.com/tradeoffer/new'), 'safe', 'official sites are never matched');
  assert.equal(await verdict('https://store.steampowered.com/app/730'), 'safe');
  assert.equal(await verdict('https://www.google.com'), 'safe');
});

test('rules: bad regexes are skipped, not fatal', () => {
  const compiled = compileRules({ patterns: [{ id: 'bad', regex: '(' }, { id: 'ok', regex: 'x' }] });
  assert.equal(compiled.patterns.length, 1);
});

test('key tests explain common mistakes', async () => {
  const { testSafeBrowsingKey, testVirusTotalKey } = await import('../src/checks/keyTest.js');
  const goodKey = 'AIza' + 'x'.repeat(35);
  const reply = (status, body = {}) => async () => ({ status, ok: status === 200, json: async () => body });
  assert.match((await testSafeBrowsingKey('my-project-123')).message, /AIza/);
  assert.equal((await testSafeBrowsingKey(goodKey, { fetchImpl: reply(200) })).ok, true);
  const disabled = await testSafeBrowsingKey(goodKey, { fetchImpl: reply(403, { error: { message: 'Safe Browsing API has not been used in project 1 before or it is disabled.', details: [{ reason: 'SERVICE_DISABLED' }] } }) });
  assert.match(disabled.message, /Library.*Enable/);
  const blocked = await testSafeBrowsingKey(goodKey, { fetchImpl: reply(403, { error: { message: 'Requests to this API are blocked.', details: [{ reason: 'API_KEY_SERVICE_BLOCKED' }] } }) });
  assert.match(blocked.message, /API restrictions/);
  const invalid = await testSafeBrowsingKey(goodKey, { fetchImpl: reply(400, { error: { message: 'API key not valid.', details: [{ reason: 'API_KEY_INVALID' }] } }) });
  assert.match(invalid.message, /isn’t valid/);
  assert.match((await testVirusTotalKey('short')).message, /64/);
  assert.equal((await testVirusTotalKey('a'.repeat(64), { fetchImpl: reply(200) })).ok, true);
  assert.match((await testVirusTotalKey('a'.repeat(64), { fetchImpl: reply(401) })).message, /isn’t valid/);
});
