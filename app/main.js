// Anti-Linkem Windows app: the Electron main process.
//
// Windows starts this app with the clicked link once the user picks Anti-Linkem
// as their default browser. The link is checked WITHOUT being opened; safe links
// go on to the user's real browser, malicious ones are closed with a warning.
// No checked link is ever loaded in any window of this app.

import { app, BrowserWindow, Tray, Menu, ipcMain, clipboard, shell, nativeImage, dialog } from 'electron';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkLink, verdictFor } from '../src/index.js';
import { checkSafeBrowsing } from '../src/checks/safeBrowsing.js';
import { withTimeout } from '../src/timeout.js';
import { log, logFolder } from './log.js';
import { parseLink, cleanHost, registrableDomain } from '../src/url.js';
import { lookupReports, reportFindings, submitScan, waitForScan } from '../src/checks/virustotal.js';
import { testSafeBrowsingKey, testVirusTotalKey } from '../src/checks/keyTest.js';
import { decide, defang } from './decide.js';
import { emptyHistory, recordCheck, lookup, listHistory, removeLink, linkKey } from './history.js';
import { loadSettings, saveSettings, readJson, writeJson } from './store.js';
import { startFeeds } from './feedsUpdater.js';
import { registerAsBrowser, findBrowsers, openInBrowser, APP_NAME, runsOnStartup, setRunOnStartup, STARTUP_FLAG } from './windows.js';
import { TRAY_ICON } from './icon.js';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = join(here, '..');
const REPORT_URL = 'https://github.com/AuraKD/anti-linkem/issues/new';
// The only pages the key guide may open.
const GUIDE_LINKS = new Set([
  'https://console.cloud.google.com/projectcreate',
  'https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com',
  'https://console.cloud.google.com/apis/credentials',
  'https://www.virustotal.com/gui/join-us',
  'https://www.virustotal.com/gui/my-apikey',
  'https://github.com/AuraKD/anti-linkem/blob/main/docs/api-keys.md',
]);

if (!app.isPackaged) {
  try {
    process.loadEnvFile(join(appRoot, '.env')); // developer keys while running with npm start
  } catch {
    // no .env, fine
  }
}

let settings;
let history;
let feeds;
let tray;
let win = null;
let state = { view: 'home' };
let current = null; // the link being handled right now
let lastLink = null; // for "Report last link"
let pendingOpen = null; // link waiting for the user to choose a browser

const linkFromArgs = (argv) => argv.find((arg) => /^https?:\/\//i.test(arg));

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', (_event, argv) => {
    const link = linkFromArgs(argv);
    if (link) handleLink(link);
    else if (!argv.includes(STARTUP_FLAG)) show('home');
  });
  app.whenReady().then(start);
}

// Keep running in the tray when the window is closed.
app.on('window-all-closed', () => {});

async function start() {
  settings = loadSettings();
  history = readJson('history.json', emptyHistory());
  feeds = startFeeds(appRoot, { extraDomains: () => settings.blocked ?? [] });

  if (process.platform === 'win32') {
    const command = app.isPackaged ? `"${process.execPath}"` : `"${process.execPath}" "${app.getAppPath()}"`;
    registerAsBrowser(command)
      .then(() => {
        settings.registered = true;
        saveSettings(settings);
      })
      .catch(() => {});
  }

  createTray();
  const link = linkFromArgs(process.argv);
  if (link) handleLink(link);
  else if (!app.isPackaged && process.env.ANTI_LINKEM_VIEW in actions) actions[process.env.ANTI_LINKEM_VIEW]({ which: process.env.ANTI_LINKEM_WHICH }); // developer preview of a screen
  else if (process.argv.includes(STARTUP_FLAG)) log('started with Windows, waiting in the tray');
  else show('home');
}

// ---------- the window ----------

function getWindow() {
  if (win && !win.isDestroyed()) return win;
  win = new BrowserWindow({
    width: 500,
    height: 620,
    minWidth: 420,
    minHeight: 480,
    show: false,
    title: APP_NAME,
    autoHideMenuBar: true,
    icon: nativeImage.createFromDataURL(TRAY_ICON),
    webPreferences: {
      preload: join(here, 'preload.cjs'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
    },
  });
  // The window only ever shows our own screen. Block any navigation or pop-up.
  win.webContents.on('will-navigate', (event) => event.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.loadFile(join(here, 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  return win;
}

function publicSettings() {
  return {
    browser: settings.browser,
    autoOpenSafe: settings.autoOpenSafe,
    vtKeySet: Boolean(settings.vtKey),
    sbKeySet: Boolean(settings.sbKey || process.env.GOOGLE_SAFE_BROWSING_KEY),
    feedsUpdated: feeds?.lastUpdated ?? null,
    blocked: settings.blocked ?? [],
    allowed: settings.allowed ?? [],
  };
}

function show(view, data = {}) {
  const extra = view === 'home' ? { recent: listHistory(history, { limit: 6 }) } : {};
  state = { view, ...extra, ...data, settings: publicSettings() };
  const window = getWindow();
  if (!window.webContents.isLoading()) window.webContents.send('state', state);
  if (window.isMinimized()) window.restore();
  window.show();
  window.focus();
}

function hide() {
  if (win && !win.isDestroyed()) win.hide();
}

// ---------- checking a link ----------

const CHECK_LIMIT_MS = 6000; // the longest any online check may take before we carry on without it

async function handleLink(raw) {
  const ticket = { raw };
  current = ticket;
  const started = Date.now();
  log(`check start ${raw}`);
  try {
    await runChecks(raw, ticket);
  } catch (error) {
    // Never leave the user on a spinner: show what we have and let them decide.
    log(`check failed ${error?.stack ?? error}`);
    if (current !== ticket) return;
    const link = parseLink(raw)?.href ?? raw;
    const host = parseLink(raw) ? cleanHost(parseLink(raw)) : null;
    const findings = [{ id: 'check-error', severity: 'warn', message: 'Anti-Linkem hit a problem while checking this link, so it could not finish. Only open it if you trust it.' }];
    current = { ticket, link, host, findings, verdict: 'suspicious', decision: 'review', seen: { count: 0, recurring: false, siteCount: 0 } };
    show('review', viewData());
  } finally {
    log(`check end after ${Date.now() - started} ms`);
  }
}

async function runChecks(raw, ticket) {
  const parsed = parseLink(raw);
  const host = parsed ? cleanHost(parsed) : null;
  show('checking', { link: raw, host, status: 'Checking the address…' });

  // Offline checks first: these are instant.
  const quick = await checkLink(raw, { safeBrowsing: false, threatData: feeds.threatData });
  if (current !== ticket) return;

  const link = quick.url ?? raw;
  if (quick.url && quick.verdict !== 'dangerous' && host && isAllowed(host)) {
    log('site is on the always-allow list');
    recordCheck(history, { link, host, verdict: quick.verdict });
    markLetThrough(link, 'always allowed');
    current = { ticket, link, host, findings: quick.findings, verdict: quick.verdict, decision: 'open', seen: { count: 0, recurring: false, siteCount: 0 } };
    return openLink(link);
  }
  const findings = [...quick.findings];
  let vtKnown = false;
  let vtWorking = Boolean(settings.vtKey);
  let incomplete = false;

  // Online checks run side by side, each with a hard time limit.
  if (quick.verdict !== 'dangerous' && quick.url) {
    const sbKey = settings.sbKey || process.env.GOOGLE_SAFE_BROWSING_KEY;
    show('checking', { link: raw, host, status: 'Asking Google and VirusTotal…' });
    const tGoogle = Date.now();
    const google = withTimeout(
      checkSafeBrowsing(quick.url, { apiKey: sbKey }).then((r) => (log(`google ${Date.now() - tGoogle} ms`), r)),
      CHECK_LIMIT_MS,
      (reason) => (log(`google gave up: ${reason?.message ?? reason}`), [{ id: 'safe-browsing-error', severity: 'info', message: reason === 'timeout' ? 'Google Safe Browsing took too long, so it was skipped.' : 'Couldn’t reach Google Safe Browsing.' }]),
    );
    const tVt = Date.now();
    const virusTotal = settings.vtKey
      ? withTimeout(
          lookupReports(quick.url, settings.vtKey).then((r) => (log(`virustotal ${Date.now() - tVt} ms`), r)),
          CHECK_LIMIT_MS,
          (reason) => (log(`virustotal gave up: ${reason?.message ?? reason}`), { failed: true, message: reason === 'timeout' ? 'VirusTotal took too long, so it was skipped.' : reason.message }),
        )
      : Promise.resolve(null);

    const [googleFindings, reports] = await Promise.all([google, virusTotal]);
    if (current !== ticket) return;
    findings.push(...googleFindings);
    if (reports?.failed) {
      vtWorking = false;
      findings.push({ id: 'vt-error', severity: 'info', message: reports.message });
    } else if (reports) {
      vtKnown = reports.known;
      findings.push(...reportFindings(reports));
    }

    // If you've added keys but none of the online checks finished, don't open the
    // link on the strength of the offline checks alone: ask first.
    const googleDone = Boolean(sbKey) && !googleFindings.some((f) => f.id === 'safe-browsing-error');
    const vtDone = Boolean(reports) && !reports.failed;
    if ((sbKey || settings.vtKey) && !googleDone && !vtDone) {
      incomplete = true;
      findings.push({ id: 'check-incomplete', severity: 'warn', message: 'The online checks (Google and VirusTotal) didn’t give an answer, so only the offline checks ran. This can happen with no internet, a slow service, or a key problem. Only open this if you trust where it came from.' });
    }
  }
  const shown = findings.filter((f) => f.id !== 'safe-browsing-skipped');

  const before = lookup(history, link);
  const verdict = verdictFor(shown);
  const seen = recordCheck(history, { link, host: host ?? '', verdict });
  writeJson('history.json', history);

  let decision = quick.url
    ? decide({ findings: shown, vtKeySet: vtWorking, vtKnown, seenSafeBefore: before?.lastVerdict === 'safe', autoOpenSafe: settings.autoOpenSafe })
    : 'review';
  // Only the "couldn't check" warning? Show the dedicated screen rather than "Suspicious".
  if (decision === 'review' && incomplete && !shown.some((f) => f.severity === 'warn' && f.id !== 'check-incomplete')) decision = 'incomplete';
  current = { ticket, link, host, findings: shown, verdict, decision, seen };
  lastLink = { link, host, verdict, findings: shown };
  log(`decision ${decision}`);

  if (decision === 'open') return openLink(link);
  show(decision, viewData());
}

function isAllowed(host) {
  const domain = registrableDomain(host);
  return (settings.allowed ?? []).some((d) => d === domain || host === d || host.endsWith(`.${d}`));
}

/** Note in History that the user let a link through themselves. */
function markLetThrough(link, how = 'let through') {
  const entry = history.links[linkKey(link)];
  if (entry) {
    entry.letThrough = (entry.letThrough ?? 0) + 1;
    entry.lastAction = how;
  }
  writeJson('history.json', history);
}

/** The link on screen right now, even while it's still being checked. */
function linkOnScreen() {
  if (!current) return null;
  if (current.link) return current.link;
  const parsed = current.raw ? parseLink(current.raw) : null;
  return parsed && /^https?:$/.test(parsed.protocol) ? parsed.href : null;
}

function letThrough() {
  const link = linkOnScreen();
  if (!link) return;
  log(`user let a link through (${state.view})`);
  if (!current.link) {
    // still checking: stop the checks and open it now
    const host = cleanHost(parseLink(link));
    recordCheck(history, { link, host, verdict: 'unchecked' });
    current = { link, host, findings: [], verdict: 'unchecked', decision: 'open', seen: { count: 0, recurring: false, siteCount: 0 } };
  }
  markLetThrough(link);
  openLink(link);
}

function viewData() {
  const { link, host, findings, verdict, seen } = current;
  return {
    link,
    displayLink: current.decision === 'block' ? defang(link) : link,
    host,
    verdict,
    findings,
    seen: { count: seen.count, recurring: seen.recurring, siteCount: seen.siteCount },
  };
}

function openLink(link) {
  if (!settings.browser?.path) {
    pendingOpen = link;
    return showSettings('Choose which browser safe links should open in.');
  }
  const name = settings.browser.name ?? 'your browser';
  log(`opening in ${settings.browser.path}`);
  openInBrowser(settings.browser.path, link)
    .then(() => hide())
    .catch((error) => {
      log(`browser failed: ${error.message}`);
      pendingOpen = link;
      showSettings(`Anti-Linkem couldn’t start ${name} (${error.code ?? error.message}). Choose your browser again.`);
    });
}

async function scanUnknown() {
  if (!current || current.decision !== 'unknown') return;
  const scanning = current;
  show('scanning', { ...viewData(), status: 'Sending to VirusTotal…' });
  try {
    const analysisId = await submitScan(scanning.link, settings.vtKey);
    const result = await waitForScan(analysisId, settings.vtKey, {
      onProgress: (status) => {
        if (current === scanning) show('scanning', { ...viewData(), status: status === 'completed' ? 'Finishing…' : 'VirusTotal is scanning the link…' });
      },
    });
    if (current !== scanning) return;
    if (!result.done) {
      scanning.findings.push({ id: 'vt-timeout', severity: 'warn', message: 'VirusTotal did not finish in time. Try again in a few minutes.' });
    } else {
      scanning.findings.push(...reportFindings({ url: result.report, domain: null }));
    }
  } catch (error) {
    scanning.findings.push({ id: 'vt-error', severity: 'warn', message: `Scan failed: ${error.message}` });
  }
  scanning.verdict = verdictFor(scanning.findings);
  scanning.decision = decide({ findings: scanning.findings, vtKeySet: true, vtKnown: true, seenSafeBefore: false, autoOpenSafe: false });
  const entry = history.links[linkKey(scanning.link)];
  if (entry) entry.lastVerdict = scanning.verdict;
  writeJson('history.json', history);
  lastLink = { link: scanning.link, host: scanning.host, verdict: scanning.verdict, findings: scanning.findings };
  show(scanning.decision, viewData());
}

// ---------- settings, history, reports ----------

// Installed browsers with their own icons, for the click-to-pick list.
async function browsersWithIcons() {
  const browsers = await findBrowsers().catch(() => []);
  return Promise.all(
    browsers.map(async (browser) => {
      const icon = await app.getFileIcon(browser.path, { size: 'large' }).catch(() => null);
      return { ...browser, icon: icon && !icon.isEmpty() ? icon.toDataURL() : null };
    }),
  );
}

// Only the installed Windows app: from source, Windows would start a bare Electron.
const canRunOnStartup = () => process.platform === 'win32' && app.isPackaged;

async function showSettings(notice) {
  const [browsers, runOnStartup] = await Promise.all([browsersWithIcons(), canRunOnStartup() ? runsOnStartup() : null]);
  show('settings', { notice, browsers, runOnStartup });
}

function showHistory(query = '') {
  show('history', { items: listHistory(history, { query }), query });
}

function reportLast(note = '') {
  if (!lastLink) return show('home', { notice: 'No link has been checked yet.' });
  const body = [
    `**Link (defanged):** \`${defang(lastLink.link)}\``,
    `**Anti-Linkem said:** ${lastLink.verdict}`,
    '',
    '**What happened:**',
    note || '_(no details given)_',
    '',
    '<sub>Sent from the Anti-Linkem app. Please do not click the link.</sub>',
  ].join('\n');
  const url = `${REPORT_URL}?${new URLSearchParams({ title: `Report: ${defang(lastLink.host ?? lastLink.link)}`, body, labels: 'link-report' })}`;
  if (!settings.browser?.path) return showSettings('Choose a browser first, so the report can open on GitHub.');
  openInBrowser(settings.browser.path, url).catch((error) => log(`browser failed: ${error.message}`));
  show('home', { notice: 'Report opened on GitHub. Thanks for helping everyone stay safe!' });
}

const actions = {
  ready: () => state,
  home: () => show('home'),
  openLogs: () => shell.openPath(logFolder()),
  history: ({ query } = {}) => showHistory(query),
  settings: () => showSettings(),
  check: ({ link }) => link && handleLink(link),
  open: () => {
    if (current?.decision === 'safe') return openLink(current.link);
    if (current && current.decision !== 'block') letThrough();
  },
  letThrough: () => {
    if (current?.decision === 'block') return show('confirmDanger', viewData());
    return letThrough();
  },
  letThroughDanger: () => {
    if (current?.decision === 'block' && state.view === 'confirmDanger') letThrough();
  },
  recheck: () => current?.link && handleLink(current.link),
  backToVerdict: () => current?.decision && show(current.decision, viewData()),
  allowSite: () => {
    if (!current?.host || current.decision === 'block') return;
    const domain = registrableDomain(current.host);
    settings.allowed = [...new Set([...(settings.allowed ?? []), domain])];
    saveSettings(settings);
    log('site added to always-allow list');
    letThrough();
  },
  disallowSite: ({ domain }) => {
    settings.allowed = (settings.allowed ?? []).filter((d) => d !== domain);
    saveSettings(settings);
    showSettings(`${domain} will be checked again.`);
  },
  cancel: () => {
    if (current && (state.view === 'checking' || state.view === 'scanning')) current = null; // drop the late result
    hide();
  },
  copy: () => current && clipboard.writeText(current.decision === 'block' ? defang(current.link) : current.link),
  scan: () => scanUnknown(),
  blockSite: () => {
    if (!current?.host) return;
    const domain = registrableDomain(current.host);
    settings.blocked = [...new Set([...(settings.blocked ?? []), domain])];
    saveSettings(settings);
    feeds.reloadExtras();
    show('home', { notice: `${domain} is now blocked.` });
  },
  unblockSite: ({ domain }) => {
    settings.blocked = (settings.blocked ?? []).filter((d) => d !== domain);
    saveSettings(settings);
    feeds.reloadExtras();
    showSettings(`${domain} is no longer blocked.`);
  },
  setRunOnStartup: async ({ on }) => {
    if (!canRunOnStartup()) return;
    try {
      await setRunOnStartup(Boolean(on), `"${process.execPath}"`);
    } catch (error) {
      log(`run on startup failed: ${error.message}`);
      showSettings('Couldn’t change the startup setting. Try Task Manager > Startup apps instead.');
    }
  },
  report: () => show('report', lastLink ? { link: defang(lastLink.link), verdict: lastLink.verdict } : {}),
  sendReport: ({ note }) => reportLast(note),
  deleteHistory: ({ link }) => {
    removeLink(history, link);
    writeJson('history.json', history);
    showHistory();
  },
  clearHistory: () => {
    history = emptyHistory();
    writeJson('history.json', history);
    showHistory();
  },
  saveSettings: (changes = {}) => {
    if ('autoOpenSafe' in changes) settings.autoOpenSafe = Boolean(changes.autoOpenSafe);
    if (typeof changes.vtKey === 'string') settings.vtKey = changes.vtKey.trim();
    if (typeof changes.sbKey === 'string') settings.sbKey = changes.sbKey.trim();
    if (changes.browser?.path) settings.browser = { name: String(changes.browser.name ?? 'Browser'), path: String(changes.browser.path) };
    saveSettings(settings);
    if (pendingOpen && settings.browser?.path) {
      const link = pendingOpen;
      pendingOpen = null;
      return openLink(link);
    }
    if (changes.quiet) return { ok: true };
    return showSettings('Saved.');
  },
  pickBrowserFile: async () => {
    const result = await dialog.showOpenDialog(getWindow(), { title: 'Choose your browser', filters: [{ name: 'Programs', extensions: ['exe'] }], properties: ['openFile'] });
    if (result.canceled || !result.filePaths[0]) return null;
    const path = result.filePaths[0];
    return actions.saveSettings({ browser: { name: path.split('\\').pop().replace(/\.exe$/i, ''), path } });
  },
  guide: ({ which } = {}) => show('guide', { which: which === 'virustotal' ? 'virustotal' : 'google' }),
  // Opens a page from the key guide (Google Cloud or VirusTotal) in the user's browser.
  openGuideLink: ({ url }) => {
    if (!GUIDE_LINKS.has(url)) return null;
    if (settings.browser?.path) return openInBrowser(settings.browser.path, url).then(() => true, () => false);
    return shell.openExternal(url); // no browser chosen yet: Windows opens it (through Anti-Linkem if it's the default)
  },
  testKey: async ({ which, key }) => {
    const value = (key || (which === 'virustotal' ? settings.vtKey : settings.sbKey || process.env.GOOGLE_SAFE_BROWSING_KEY) || '').trim();
    return which === 'virustotal' ? testVirusTotalKey(value) : testSafeBrowsingKey(value);
  },
  makeDefault: () => shell.openExternal(`ms-settings:defaultapps?registeredAppUser=${encodeURIComponent(APP_NAME)}`),
};

ipcMain.handle('action', async (_event, name, payload) => {
  const handler = actions[name];
  if (!handler) return null;
  return handler(payload ?? {});
});

// ---------- tray ----------

function createTray() {
  tray = new Tray(nativeImage.createFromDataURL(TRAY_ICON));
  tray.setToolTip(APP_NAME);
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Open Anti-Linkem', click: () => show('home') },
      { label: 'Report last link', click: () => actions.report() },
      { label: 'History', click: () => showHistory() },
      { label: 'Settings', click: () => showSettings() },
      { type: 'separator' },
      { label: 'Quit', click: () => app.quit() },
    ]),
  );
  tray.on('click', () => show('home'));
}
