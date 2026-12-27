// electron-builder runs this on the finished Store manifest (build.appxManifestCreated).
//
// The Store refuses versions that start with 0, so the package's first number is one
// higher than the app's: app 0.2.0 is package 1.2.0.0, and app 1.0.0 will be 2.0.0.0.
// Newer apps always get a higher package version, which is how the Store finds updates.
// The app itself keeps showing its own version.

import { readFileSync, writeFileSync } from 'node:fs';

export function toStoreVersion(version) {
  const [major, minor, patch] = version.split(/[.-]/).map(Number);
  return `${major + 1}.${minor}.${patch}.0`;
}

export default function appxManifestCreated(manifestPath) {
  const manifest = readFileSync(manifestPath, 'utf8');
  writeFileSync(manifestPath, manifest.replace(/(<Identity [^>]*Version=")([^"]+)"/, (_, start, version) => `${start}${toStoreVersion(version)}"`));
}
