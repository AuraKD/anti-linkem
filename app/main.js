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
import { parseLink, cleanHost, registrableDomain } from '../src/url.js';
import { lookupReports, reportFindings, submitScan, waitForScan } from '../src/checks/virustotal.js';
import { testSafeBrowsingKey, testVirusTotalKey } from '../src/checks/keyTest.js';
import { decide, defang } from './decide.js';
import { emptyHistory, recordCheck, lookup, listHistory, removeLink, linkKey } from './history.js';
import { loadSettings, saveSettings, readJson, writeJson } from './store.js';
import { startFeeds } from './feedsUpdater.js';
import { registerAsBrowser, findBrowsers, openInBrowser, APP_NAME } from './windows.js';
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
    else show('home');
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

async function handleLink(raw) {
  const ticket = {};
  current = ticket;
  const parsed = parseLink(raw);
  const host = parsed ? cleanHost(parsed) : null;
  show('checking', { link: raw, host });

  const quick = await checkLink(raw, {
    apiKey: settings.sbKey || process.env.GOOGLE_SAFE_BROWSING_KEY,
    threatData: feeds.threatData,
  });
  if (current !== ticket) return; // a newer link arrived while we were checking

  const link = quick.url ?? raw;
  const findings = quick.findings.filter((f) => f.id !== 'safe-browsing-skipped');
  let vtKnown = false;
  let vtWorking = Boolean(settings.vtKey);

  if (quick.verdict !== 'dangerous' && settings.vtKey && quick.url) {
    try {
      const reports = await lookupReports(quick.url, settings.vtKey);
      vtKnown = reports.known;
      findings.push(...reportFindings(reports));
    } catch (error) {
      vtWorking = false;
      findings.push({ id: 'vt-error', severity: 'info', message: error.message });
    }
  }
  if (current !== ticket) return;

  const before = lookup(history, link);
  const verdict = verdictFor(findings);
  const seen = recordCheck(history, { link, host: host ?? '', verdict });
  writeJson('history.json', history);

  const decision = quick.url
    ? decide({ findings, vtKeySet: vtWorking, vtKnown, seenSafeBefore: before?.lastVerdict === 'safe', autoOpenSafe: settings.autoOpenSafe })
    : 'review';
  current = { ticket, link, host, findings, verdict, decision, seen };
  lastLink = { link, host, verdict, findings };

  if (decision === 'open') return openLink(link);
  show(decision, viewData());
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
  openInBrowser(settings.browser.path, link);
  hide();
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

async function showSettings(notice) {
  show('settings', { notice, browsers: await browsersWithIcons() });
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
  openInBrowser(settings.browser.path, url);
  show('home', { notice: 'Report opened on GitHub. Thanks for helping everyone stay safe!' });
}

const actions = {
  ready: () => state,
  home: () => show('home'),
  history: ({ query } = {}) => showHistory(query),
  settings: () => showSettings(),
  check: ({ link }) => link && handleLink(link),
  open: () => {
    if (current && current.decision !== 'block') openLink(current.link);
  },
  cancel: () => hide(),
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
    if (settings.browser?.path) return openInBrowser(settings.browser.path, url);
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
