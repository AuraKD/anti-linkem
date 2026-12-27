import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { startUpdates } from '../app/updates.js';

// A stand-in for electron-updater whose next check does whatever the test says.
function setup(onCheck = () => {}) {
  const updater = new EventEmitter();
  const seen = { states: [], ready: [], installs: [], checks: 0 };
  updater.next = onCheck;
  updater.checkForUpdates = async () => {
    seen.checks++;
    return updater.next(updater);
  };
  updater.quitAndInstall = (...args) => seen.installs.push(args);
  const updates = startUpdates({ updater, onChange: (s) => seen.states.push(s.status), onReady: (v) => seen.ready.push(v) });
  return { updater, updates, seen };
}
const offer = (version) => (updater) => {
  updater.emit('update-available', { version });
  updater.emit('download-progress', { percent: 41.7 });
  updater.emit('update-downloaded', { version });
};

test('a new version is downloaded, announced once and installed when asked', async () => {
  const { updates, seen } = setup(offer('0.3.0'));
  updates.install();
  assert.deepEqual(seen.installs, [], 'nothing to install yet');
  await updates.check();
  assert.deepEqual(seen.states, ['checking', 'downloading', 'downloading', 'ready']);
  assert.deepEqual(updates.state, { status: 'ready', version: '0.3.0' });
  await updates.check(); // the 6-hourly check finds the same version again
  assert.deepEqual(seen.ready, ['0.3.0']);
  updates.install();
  assert.deepEqual(seen.installs, [[true, true]], 'silent, and starts the app again');
});

test('a ready update survives a failed check and is replaced by a newer one', async () => {
  const { updater, updates, seen } = setup(offer('0.3.0'));
  await updates.check();
  updater.next = () => {
    updater.emit('error', new Error('offline'));
    throw new Error('offline');
  };
  await updates.check();
  assert.equal(updates.state.status, 'ready');
  updater.next = offer('0.4.0');
  await updates.check();
  assert.deepEqual(updates.state, { status: 'ready', version: '0.4.0' });
  assert.deepEqual(seen.ready, ['0.3.0', '0.4.0']);
});

test('no new version, no internet and a broken download never get stuck', async () => {
  const { updater, updates } = setup((u) => void u.emit('update-not-available', {}));
  await updates.check();
  assert.equal(updates.state.status, 'current');
  updater.next = () => {
    throw new Error('offline');
  };
  await updates.check();
  assert.equal(updates.state.status, 'error');
  updater.next = () => {
    updater.emit('update-available', { version: '0.3.0' });
    updater.emit('error', new Error('sha512 checksum mismatch'));
    return { downloadPromise: Promise.reject(new Error('sha512 checksum mismatch')) };
  };
  await updates.check();
  assert.equal(updates.state.status, 'error', 'a tampered download is never offered');
});

test('a copy run from source never looks for updates', async () => {
  const updates = startUpdates({ updater: null });
  await updates.check();
  updates.install();
  assert.equal(updates.state.status, 'off');
});

test('the Microsoft Store version leaves updates to the Store', async () => {
  const updates = startUpdates({ updater: null, fromStore: true });
  await updates.check();
  updates.install();
  assert.equal(updates.state.status, 'store');
});

test('releases carry what installed apps need to update', () => {
  const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
  const { version, build } = JSON.parse(read('package.json'));
  assert.deepEqual(build.publish, { provider: 'github', owner: 'AuraKD', repo: 'anti-linkem' });
  assert.match(read('.github/workflows/release.yml'), /files: \|\n(?: +dist\/.*\n)* +dist\/latest\.yml/);
  assert.equal(JSON.parse(read('extension/manifest.json')).version, version, 'the extension has the app’s version');
  assert.ok(read('extension/background.js').includes(`const VERSION = '${version}';`), 'so does its background script');
});
