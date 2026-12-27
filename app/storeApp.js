// The parts that differ when Anti-Linkem was installed from the Microsoft Store.

import { cpSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

const APPLICATION_ID = 'AntiLinkem'; // build.appx.applicationId in package.json

/**
 * The id Windows knows the Store app by, for example "AuraKD.Anti-Linkem_abc123!AntiLinkem".
 * It is spelled out in the folder Windows installs the app to:
 * C:\Program Files\WindowsApps\<name>_<version>_<arch>__<publisher>\app\Anti-Linkem.exe
 */
export function storeAppId(exePath) {
  const match = /\\WindowsApps\\([^\\_]+)_[^\\_]+_[^\\_]+_[^\\_]*_([^\\_]+)\\/i.exec(exePath);
  return match ? `${match[1]}_${match[2]}!${APPLICATION_ID}` : null;
}

function versionIn(folder) {
  try {
    return JSON.parse(readFileSync(join(folder, 'manifest.json'), 'utf8')).version;
  } catch {
    return null;
  }
}

/** Put this app version's browser extension in a folder that stays the same after updates. */
export function copyExtension(from, to) {
  if (versionIn(to) === versionIn(from)) return;
  // The manifest goes last: with it in place, the copy counts as finished.
  rmSync(join(to, 'manifest.json'), { force: true });
  cpSync(from, to, { recursive: true, filter: (path) => path !== join(from, 'manifest.json') });
  cpSync(join(from, 'manifest.json'), join(to, 'manifest.json'));
}
