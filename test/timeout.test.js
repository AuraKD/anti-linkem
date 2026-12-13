import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTimeout, timeoutSignal } from '../src/timeout.js';
import { checkSafeBrowsing } from '../src/checks/safeBrowsing.js';

test('withTimeout gives up on a check that never answers', async () => {
  const started = Date.now();
  const result = await withTimeout(new Promise(() => {}), 50, (reason) => reason);
  assert.equal(result, 'timeout');
  assert.ok(Date.now() - started < 1000);
});

test('withTimeout turns a failure into the fallback instead of throwing', async () => {
  const result = await withTimeout(Promise.reject(new Error('boom')), 1000, (reason) => reason.message);
  assert.equal(result, 'boom');
});

test('withTimeout passes a quick answer straight through', async () => {
  assert.equal(await withTimeout(Promise.resolve(7), 1000, () => 0), 7);
});

test('timeoutSignal aborts after the time limit', async () => {
  const signal = timeoutSignal(20);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(signal.aborted, true);
});

test('Safe Browsing check survives an unreadable answer', async () => {
  const fetchImpl = async () => ({ ok: true, json: async () => { throw new Error('cut off'); } });
  const findings = await checkSafeBrowsing('https://www.youtube.com/watch?v=x', { apiKey: 'k', fetchImpl });
  assert.equal(findings[0].id, 'safe-browsing-error');
});

test('Safe Browsing check gives up when Google never answers', async () => {
  const fetchImpl = (_url, { signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
  const started = Date.now();
  const findings = await checkSafeBrowsing('https://www.youtube.com/watch?v=x', { apiKey: 'k', fetchImpl, timeoutMs: 50 });
  assert.equal(findings[0].id, 'safe-browsing-error');
  assert.match(findings[0].message, /timed out/);
  assert.ok(Date.now() - started < 1000);
});
