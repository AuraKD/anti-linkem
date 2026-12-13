// A small log file (anti-linkem.log in the app's data folder) so slow or failed
// checks can be diagnosed. Only timings, decisions and errors are written:
// links are logged without their query string, and API keys never are.

import { app } from 'electron';
import { appendFileSync, statSync, renameSync } from 'node:fs';
import { join } from 'node:path';

const MAX_BYTES = 512 * 1024;

export function logFolder() {
  return app.getPath('userData');
}

function stripQuery(text) {
  return String(text).replace(/(https?:\/\/[^\s?#]+)[?#]\S*/gi, '$1?…');
}

export function log(message) {
  try {
    const file = join(logFolder(), 'anti-linkem.log');
    try {
      if (statSync(file).size > MAX_BYTES) renameSync(file, `${file}.old`);
    } catch {
      // no log yet
    }
    appendFileSync(file, `${new Date().toISOString()} ${stripQuery(message)}\n`);
  } catch {
    // logging must never break the app
  }
}
