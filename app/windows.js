// Windows-specific parts: registering Anti-Linkem as a browser choice, finding
// the user's real browsers, and handing safe links to them.
//
// Everything is written to HKEY_CURRENT_USER, so no admin rights are needed.
// Windows never lets an app make itself the default browser; the user picks it
// in Settings > Apps > Default apps.

import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync } from 'node:fs';

const run = promisify(execFile);
export const APP_KEY = 'AntiLinkem';
export const APP_NAME = 'Anti-Linkem';
const PROG_ID = 'AntiLinkemURL';
// Windows' own startup list (what Task Manager shows under "Startup apps"), and
// where Task Manager remembers that the user disabled an entry there.
// build/installer.nsh writes the same entries, so keep the two in step.
const RUN_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
const RUN_APPROVED_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run';
export const STARTUP_FLAG = '--startup'; // tells the app to start quietly in the tray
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

/** Did Task Manager disable this startup entry? It saves a value whose first byte is odd. */
export function isStartupDisabled(output) {
  const match = String(output).match(/\sREG_BINARY\s+([0-9a-f]{2})/i);
  return match ? parseInt(match[1], 16) % 2 === 1 : false;
}

/** Will Windows start Anti-Linkem when the user signs in? */
export async function runsOnStartup(query = reg) {
  try {
    await query('query', RUN_KEY, '/v', APP_NAME);
  } catch {
    return false; // no entry
  }
  try {
    return !isStartupDisabled((await query('query', RUN_APPROVED_KEY, '/v', APP_NAME)).stdout);
  } catch {
    return true; // never touched in Task Manager
  }
}

/** @param {string} command how Windows should start us, e.g. "C:\...\Anti-Linkem.exe" */
export async function setRunOnStartup(on, command, run = reg) {
  if (on) await run('add', RUN_KEY, '/v', APP_NAME, '/t', 'REG_SZ', '/d', `${command} ${STARTUP_FLAG}`, '/f');
  else await run('delete', RUN_KEY, '/v', APP_NAME, '/f').catch(() => {}); // already gone
  // Forget an earlier "Disabled" in Task Manager, or turning this on would do nothing.
  await run('delete', RUN_APPROVED_KEY, '/v', APP_NAME, '/f').catch(() => {});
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

/**
 * The subkeys that `reg query <key>` lists. Windows prints them with the full hive
 * name (HKEY_LOCAL_MACHINE\...), never the short form (HKLM\...) we asked with.
 */
export function parseSubkeys(output) {
  return String(output)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^HKEY_[A-Z_]+\\.+\\StartMenuInternet\\[^\\]+$/i.test(line));
}

// Where browsers usually live, in case the registry has no entry for one.
function knownBrowserLocations(env = process.env) {
  const pf = env.ProgramFiles || 'C:\\Program Files';
  const pf86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const local = env.LOCALAPPDATA || '';
  return [
    ['Google Chrome', `${pf}\\Google\\Chrome\\Application\\chrome.exe`],
    ['Google Chrome', `${pf86}\\Google\\Chrome\\Application\\chrome.exe`],
    ['Google Chrome', `${local}\\Google\\Chrome\\Application\\chrome.exe`],
    ['Microsoft Edge', `${pf86}\\Microsoft\\Edge\\Application\\msedge.exe`],
    ['Microsoft Edge', `${pf}\\Microsoft\\Edge\\Application\\msedge.exe`],
    ['Firefox', `${pf}\\Mozilla Firefox\\firefox.exe`],
    ['Firefox', `${pf86}\\Mozilla Firefox\\firefox.exe`],
    ['Opera GX', `${local}\\Programs\\Opera GX\\opera.exe`],
    ['Opera', `${local}\\Programs\\Opera\\opera.exe`],
    ['Brave', `${pf}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe`],
    ['Brave', `${local}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe`],
    ['Vivaldi', `${local}\\Vivaldi\\Application\\vivaldi.exe`],
  ];
}

/** Find installed browsers (Chrome, Edge, Firefox, Opera GX, Brave...), excluding ourselves. */
export async function findBrowsers({ exists = existsSync } = {}) {
  const browsers = new Map();
  const add = (name, path) => {
    if (!path || !exists(path)) return;
    const key = path.toLowerCase();
    if (!browsers.has(key)) browsers.set(key, { name, path });
  };

  for (const root of ['HKCU\\Software\\Clients\\StartMenuInternet', 'HKLM\\SOFTWARE\\Clients\\StartMenuInternet', 'HKLM\\SOFTWARE\\WOW6432Node\\Clients\\StartMenuInternet']) {
    let listing;
    try {
      listing = (await reg('query', root)).stdout;
    } catch {
      continue;
    }
    for (const key of parseSubkeys(listing)) {
      if (key.toLowerCase().endsWith(`\\${APP_KEY.toLowerCase()}`)) continue;
      try {
        const name = parseDefaultValue((await reg('query', key, '/ve')).stdout) ?? key.split('\\').pop();
        const command = parseDefaultValue((await reg('query', `${key}\\shell\\open\\command`, '/ve')).stdout);
        if (command) add(name, exeFromCommand(command));
      } catch {
        // a broken registry entry; skip it
      }
    }
  }
  for (const [name, path] of knownBrowserLocations()) add(name, path);

  return [...browsers.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Hand a link to a real browser. Never use shell.openExternal for web links:
 * once Anti-Linkem is the default browser, that would just send the link back to us.
 */
export function openInBrowser(browserPath, link) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(browserPath, [link], { detached: true, stdio: 'ignore', windowsHide: false });
    } catch (error) {
      reject(error);
      return;
    }
    child.once('spawn', () => {
      child.unref();
      resolve();
    });
    child.once('error', reject);
  });
}
