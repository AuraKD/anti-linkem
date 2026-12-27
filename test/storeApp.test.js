import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { storeAppId, copyExtension } from '../app/storeApp.js';
import { toStoreVersion } from '../build/store/storeVersion.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const { build } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

test('the Store app’s id is read from its install folder', () => {
  const folder = `C:\\Program Files\\WindowsApps\\${build.appx.identityName}_0.2.0.0_x64__8wekyb3d8bbwe\\app\\Anti-Linkem.exe`;
  assert.equal(storeAppId(folder), `${build.appx.identityName}_8wekyb3d8bbwe!${build.appx.applicationId}`);
  assert.equal(storeAppId('C:\\Users\\me\\AppData\\Local\\Programs\\Anti-Linkem\\Anti-Linkem.exe'), null);
});

test('the browser extension is copied once per version, and an unfinished copy is redone', (t) => {
  const to = join(mkdtempSync(join(tmpdir(), 'al-')), 'extension');
  t.after(() => rmSync(join(to, '..'), { recursive: true }));
  const from = join(root, 'extension');
  copyExtension(from, to);
  assert.equal(readFileSync(join(to, 'background.js'), 'utf8'), readFileSync(join(from, 'background.js'), 'utf8'));
  assert.ok(existsSync(join(to, 'manifest.json')));

  writeFileSync(join(to, 'background.js'), 'old');
  copyExtension(from, to);
  assert.equal(readFileSync(join(to, 'background.js'), 'utf8'), 'old', 'same version: left alone');

  writeFileSync(join(to, 'manifest.json'), '{"version":"0.0.1"}');
  copyExtension(from, to);
  assert.notEqual(readFileSync(join(to, 'background.js'), 'utf8'), 'old', 'another version: replaced');

  writeFileSync(join(to, 'background.js'), 'half');
  rmSync(join(to, 'manifest.json'));
  copyExtension(from, to);
  assert.notEqual(readFileSync(join(to, 'background.js'), 'utf8'), 'half');
});

test('the Store manifest offers Anti-Linkem for web links and starts it in the tray', async () => {
  const manifest = readFileSync(join(root, 'build', build.appx.customManifestPath), 'utf8');
  const { STARTUP_FLAG } = await import('../app/windows.js');
  for (const scheme of ['http', 'https']) assert.match(manifest, new RegExp(`<uap3:Protocol Name="${scheme}" Parameters="&quot;%1&quot;">`));
  assert.ok(manifest.includes(`uap10:Parameters="${STARTUP_FLAG}"`));
});

test('package versions never start with 0, which the Store refuses, and keep going up', () => {
  assert.equal(toStoreVersion('0.2.0'), '1.2.0.0');
  assert.equal(toStoreVersion('0.2.1'), '1.2.1.0');
  assert.equal(toStoreVersion('1.0.0'), '2.0.0.0');
});
