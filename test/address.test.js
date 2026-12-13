import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkAddress } from '../src/checks/address.js';

test('Anti-Linkem’s own installer is not flagged', () => {
  const url = new URL('https://github.com/AuraKD/anti-linkem/releases/download/v0.1.0/Anti-Linkem-Setup-0.1.0.exe');
  const findings = checkAddress(url, 'github.com');
  assert.ok(findings.some((f) => f.id === 'own-installer' && f.severity === 'info'));
  assert.ok(!findings.some((f) => f.severity !== 'info'));
});

test('other GitHub release downloads still get the usual caution', () => {
  const url = new URL('https://github.com/someone/free-skins/releases/download/v1/skins-hack.exe');
  const finding = checkAddress(url, 'github.com').find((f) => f.id === 'risky-download');
  assert.equal(finding.severity, 'warn');
});

test('a look-alike repository does not count as the official installer', () => {
  const url = new URL('https://github.com/AuraKD-official/anti-linkem/releases/download/v0.1.0/Anti-Linkem-Setup-0.1.0.exe');
  assert.ok(checkAddress(url, 'github.com').some((f) => f.id === 'risky-download'));
});

test('a trusted rule from rules.json clears a caution but never a danger', async () => {
  const { buildThreatData } = await import('../src/checks/feeds.js');
  const { checkLink } = await import('../src/index.js');
  const threatData = buildThreatData({ rules: { trusted: [{ id: 't', regex: '^https://dl\\.example\\.com/', clears: ['risky-download'], message: 'ok' }], domains: [{ domain: 'bad.example.com' }] } });
  const ok = await checkLink('https://dl.example.com/tool.exe', { threatData, safeBrowsing: false });
  assert.equal(ok.verdict, 'safe');
  const threatData2 = buildThreatData({ rules: { trusted: [{ id: 't', regex: '^https://bad\\.example\\.com/', clears: ['risky-download', 'rules-domain'], message: 'ok' }], domains: [{ domain: 'bad.example.com' }] } });
  const bad = await checkLink('https://bad.example.com/tool.exe', { threatData: threatData2, safeBrowsing: false });
  assert.equal(bad.verdict, 'dangerous');
});
