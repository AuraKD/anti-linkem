// Windows-specific parts: registering Anti-Linkem as a browser choice, finding
// the user's real browsers, and handing safe links to them.
//
// Everything is written to HKEY_CURRENT_USER, so no admin rights are needed.
// Windows never lets an app make itself the default browser; the user picks it
// in Settings > Apps > Default apps.

import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);
export const APP_KEY = 'AntiLinkem';
export const APP_NAME = 'Anti-Linkem';
const PROG_ID = 'AntiLinkemURL';
const CLIENT_KEY = `HKCU\\Software\\Clients\\StartMenuInternet\\${APP_KEY}`;

async function reg(...args) {
  return run('reg', args, { windowsHide: true });
}

/**
 * Add the registry entries that make Anti-Linkem appear in Windows' list of browsers.
 * @param {string} command how Windows should start us, e.g. "C:\...\Anti-Linkem.exe"
 */
export async function registerAsBrowser(command) {
  const icon = `${command.split('" ')[0].replace(/"/g, '')},0`;
  const openWithUrl = `${command} "%1"`;
  const entries = [
    [CLIENT_KEY, null, APP_NAME],
    [`${CLIENT_KEY}\\DefaultIcon`, null, icon],
    [`${CLIENT_KEY}\\shell\\open\\command`, null, command],
    [`${CLIENT_KEY}\\Capabilities`, 'ApplicationName', APP_NAME],
    [`${CLIENT_KEY}\\Capabilities`, 'ApplicationDescription', 'Checks links for IP grabbers and scams before they open.'],
    [`${CLIENT_KEY}\\Capabilities`, 'ApplicationIcon', icon],
    [`${CLIENT_KEY}\\Capabilities\\StartMenu`, 'StartMenuInternet', APP_KEY],
    [`${CLIENT_KEY}\\Capabilities\\URLAssociations`, 'http', PROG_ID],
    [`${CLIENT_KEY}\\Capabilities\\URLAssociations`, 'https', PROG_ID],
    [`HKCU\\Software\\Classes\\${PROG_ID}`, null, `${APP_NAME} link`],
    [`HKCU\\Software\\Classes\\${PROG_ID}`, 'FriendlyTypeName', `${APP_NAME} link`],
    [`HKCU\\Software\\Classes\\${PROG_ID}\\DefaultIcon`, null, icon],
    [`HKCU\\Software\\Classes\\${PROG_ID}\\shell\\open\\command`, null, openWithUrl],
    ['HKCU\\Software\\RegisteredApplications', APP_NAME, `Software\\Clients\\StartMenuInternet\\${APP_KEY}\\Capabilities`],
  ];
  for (const [key, name, value] of entries) {
    await reg('add', key, ...(name ? ['/v', name] : ['/ve']), '/t', 'REG_SZ', '/d', value, '/f');
  }
}

export async function unregisterAsBrowser() {
  for (const key of [CLIENT_KEY, `HKCU\\Software\\Classes\\${PROG_ID}`]) {
    await reg('delete', key, '/f').catch(() => {});
  }
  await reg('delete', 'HKCU\\Software\\RegisteredApplications', '/v', APP_NAME, '/f').catch(() => {});
}

/** Pull the program path out of a registry command like "C:\x\chrome.exe" --flag "%1". */
export function exeFromCommand(command) {
  const text = String(command).trim();
  if (text.startsWith('"')) return text.slice(1, text.indexOf('"', 1));
  return text.split(/\s+/)[0];
}

/** Parse the "(Default)    REG_SZ    value" line that reg query prints. */
export function parseDefaultValue(output) {
  const line = String(output).split(/\r?\n/).find((l) => /\s+REG_(EXPAND_)?SZ\s+/.test(l));
  return line ? line.split(/\s+REG_(?:EXPAND_)?SZ\s+/)[1].trim() : null;
}

/** Find installed browsers (Chrome, Edge, Firefox, Opera GX, Brave...), excluding ourselves. */
export async function findBrowsers() {
  const browsers = new Map();
  for (const root of ['HKLM\\SOFTWARE\\Clients\\StartMenuInternet', 'HKCU\\Software\\Clients\\StartMenuInternet', 'HKLM\\SOFTWARE\\WOW6432Node\\Clients\\StartMenuInternet']) {
    let listing;
    try {
      listing = (await reg('query', root)).stdout;
    } catch {
      continue;
    }
    const keys = listing.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.toUpperCase().startsWith(root.toUpperCase() + '\\'));
    for (const key of keys) {
      if (key.toLowerCase().endsWith(`\\${APP_KEY.toLowerCase()}`)) continue;
      try {
        const name = parseDefaultValue((await reg('query', key, '/ve')).stdout) ?? key.split('\\').pop();
        const command = parseDefaultValue((await reg('query', `${key}\\shell\\open\\command`, '/ve')).stdout);
        if (!command) continue;
        const path = exeFromCommand(command);
        if (!browsers.has(path.toLowerCase())) browsers.set(path.toLowerCase(), { name, path });
      } catch {
        // a broken registry entry; skip it
      }
    }
  }
  return [...browsers.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Hand a link to a real browser. Never use shell.openExternal for web links:
 * once Anti-Linkem is the default browser, that would just send the link back to us.
 */
export function openInBrowser(browserPath, link) {
  const child = spawn(browserPath, [link], { detached: true, stdio: 'ignore', windowsHide: false });
  child.on('error', () => {});
  child.unref();
}
