// Saves settings and history as JSON files in the app's data folder
// (%APPDATA%\Anti-Linkem). API keys are encrypted with Windows' own
// protection (DPAPI) through Electron's safeStorage.

import { app, safeStorage } from 'electron';
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const SECRET_FIELDS = ['vtKey', 'sbKey'];

export const DEFAULT_SETTINGS = {
  browser: null, // { name, path }
  autoOpenSafe: true,
  vtKey: '',
  sbKey: '',
  registered: false,
  extensionSeen: false, // the browser extension has contacted the app
  lastVersion: '', // the app version that ran last, to notice an update
};

function dataPath(name) {
  const dir = app.getPath('userData');
  mkdirSync(dir, { recursive: true });
  return join(dir, name);
}

export function readJson(name, fallback) {
  try {
    return JSON.parse(readFileSync(dataPath(name), 'utf8'));
  } catch {
    return structuredClone(fallback);
  }
}

/** Write to a temp file first so a crash never leaves a half-written file. */
export function writeJson(name, value) {
  const path = dataPath(name);
  writeFileSync(`${path}.tmp`, JSON.stringify(value, null, 2));
  renameSync(`${path}.tmp`, path);
}

export function loadSettings() {
  const stored = readJson('settings.json', {});
  const settings = { ...DEFAULT_SETTINGS, ...stored };
  for (const field of SECRET_FIELDS) {
    const value = stored[field];
    if (value && safeStorage.isEncryptionAvailable()) {
      try {
        settings[field] = safeStorage.decryptString(Buffer.from(value, 'base64'));
      } catch {
        settings[field] = '';
      }
    }
  }
  return settings;
}

export function saveSettings(settings) {
  const toStore = { ...settings };
  for (const field of SECRET_FIELDS) {
    if (toStore[field] && safeStorage.isEncryptionAvailable()) {
      toStore[field] = safeStorage.encryptString(toStore[field]).toString('base64');
    } else if (toStore[field]) {
      toStore[field] = ''; // never store a key in plain text
    }
  }
  writeJson('settings.json', toStore);
}
