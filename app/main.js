// Anti-Linkem Windows app: the Electron main process.
//
// Windows starts this app with the clicked link once the user picks Anti-Linkem
// as their default browser. The link is checked WITHOUT being opened; safe links
// go on to the user's real browser, malicious ones are closed with a warning.
// No checked link is ever loaded in any window of this app.

import { app, BrowserWindow, Tray, Menu, ipcMain, clipboard, shell, nativeImage, dialog, Notification } from 'electron';
import electronUpdater from 'electron-updater';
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
import { startBrowserLink } from './browserLink.js';
import { startUpdates } from './updates.js';
import { storeAppId, copyExtension } from './storeApp.js';
import { TRAY_ICON } from './icon.js';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = join(here, '..');
// Installed from the Microsoft Store? Then Windows handles browser registration
// (build/store/AppxManifest.xml), and the Store handles updates.
const FROM_STORE = Boolean(process.windowsStore);
const BUNDLED_EXTENSION = app.isPackaged ? join(process.resourcesPath, 'extension') : join(appRoot, 'extension');
// The browser extension's folder. It sits outside the app's archive so a browser can load it.
// A Store app's own folder is renamed by every update, so there the browser gets a copy.
const EXTENSION_FOLDER = FROM_STORE ? join(app.getPath('home'), 'Anti-Linkem extension') : BUNDLED_EXTENSION;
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
let updates;
let tray;
let win = null;
let state = { view: 'home' };
let current = null; // the link being handled right now
let lastLink = null; // for "Report last link"
let reported = null; // the link the report screen is about
let pendingOpen = null; // link waiting for the user to choose a browser

const linkFromArgs = (argv) => argv.find((arg) => /^https?:\/\//i.test(arg));

// Same as build.appId, or Windows won't show our notifications. Store apps already have an id.
if (!FROM_STORE) app.setAppUserModelId('io.github.aurakd.antilinkem');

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

  if (process.platform === 'win32' && !FROM_STORE) {
    const command = app.isPackaged ? `"${process.execPath}"` : `"${process.execPath}" "${app.getAppPath()}"`;
    registerAsBrowser(command)
      .then(() => {
        settings.registered = true;
        saveSettings(settings);
      })
      .catch(() => {});
  }

  // Before the extension can reach us: it reloads itself when it hears of a new app version.
  if (FROM_STORE) {
    try {
      copyExtension(BUNDLED_EXTENSION, EXTENSION_FOLDER);
    } catch (error) {
      log(`copying the browser extension failed: ${error.message}`);
    }
  }

  startBrowserLink({
    version: app.getVersion(),
    onLink: handleBrowserLink,
    onSeen: () => {
      if (settings.extensionSeen) return;
      settings.extensionSeen = true;
      saveSettings(settings);
      // Update the setup screens if the user is looking at one.
      if (!win || win.isDestroyed() || !win.isVisible()) return;
      if (state.view === 'extension') actions.extension();
      else if (state.view === 'settings') showSettings();
    },
    onError: (error) => log(`browser extension link failed: ${error.message}`),
  });

  // Only the installed Windows app can replace itself with a newer version. The Store updates its own apps.
  updates = startUpdates({
    updater: process.platform === 'win32' && app.isPackaged && !FROM_STORE ? electronUpdater.autoUpdater : null,
    fromStore: FROM_STORE,
    onChange: showUpdateState,
    onReady: announceUpdate,
    log,
  });
  const updated = settings.lastVersion && settings.lastVersion !== app.getVersion();
  if (settings.lastVersion !== app.getVersion()) {
    settings.lastVersion = app.getVersion();
    saveSettings(settings);
  }

  createTray();
  const link = linkFromArgs(process.argv);
  if (link) handleLink(link);
  else if (!app.isPackaged && process.env.ANTI_LINKEM_VIEW in actions) actions[process.env.ANTI_LINKEM_VIEW]({ which: process.env.ANTI_LINKEM_WHICH }); // developer preview of a screen
  else if (process.argv.includes(STARTUP_FLAG)) log('started with Windows, waiting in the tray');
  else show('home', updated ? { notice: `Anti-Linkem was updated to version ${app.getVersion()}.` } : {});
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
  win.on('closed', closeQuestion);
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
    extensionSeen: Boolean(settings.extensionSeen),
    fromStore: FROM_STORE,
  };
}

// Screens that are about the current link. Moving to any other one drops the link.
const LINK_VIEWS = new Set(['checking', 'scanning', 'block', 'review', 'unknown', 'safe', 'incomplete', 'confirmDanger']);

function show(view, data = {}) {
  if (!LINK_VIEWS.has(view)) closeQuestion();
  const extra = view === 'home' ? { recent: listHistory(history, { limit: 6 }) } : {};
  state = { view, ...extra, ...data, settings: publicSettings(), appVersion: app.getVersion(), update: updates.state };
  const window = getWindow();
  if (!window.webContents.isLoading()) window.webContents.send('state', state);
  if (window.isMinimized()) window.restore();
  window.show();
  window.focus();
}

function hide() {
  closeQuestion();
  if (win && !win.isDestroyed()) win.hide();
}

// ---------- app updates ----------

/** Update the parts of the window about updates, without disturbing the rest of it. */
function showUpdateState(update) {
  const offerChanged = (state.update?.status === 'ready') !== (update.status === 'ready') || update.status === 'ready';
  state = { ...state, update };
  if (win && !win.isDestroyed() && !win.webContents.isLoading()) win.webContents.send('update', update);
  if (tray && offerChanged) setTrayMenu(); // not on every percent: it would close an open menu
}

let updateNotification; // kept here, or a click on it could be lost to garbage collection

/** The window is usually closed when an update is ready, so say it once with a notification. */
function announceUpdate(version) {
  if ((win && !win.isDestroyed() && win.isFocused()) || !Notification.isSupported()) return;
  updateNotification = new Notification({ title: 'Anti-Linkem update ready', body: `Version ${version} is downloaded. Open Anti-Linkem to restart and update.`, silent: true });
  // Never cover a link that is waiting for an answer.
  updateNotification.on('click', () => (LINK_VIEWS.has(state.view) && win?.isVisible() ? win.focus() : show('home')));
  updateNotification.show();
}

// ---------- checking a link ----------

const CHECK_LIMIT_MS = 6000; // the longest any online check may take before we carry on without it

async function handleLink(raw) {
  const ticket = { raw };
  closeQuestion();
  current = ticket;
  const started = Date.now();
  log(`check start ${raw}`);
  try {
    await runChecks(raw, ticket);
  } catch (error) {
    // Never leave the user on a spinner: show what we have and let them decide.
    log(`check failed ${error?.stack ?? error}`);
    if (current !== ticket) return;
    current = { ticket, ...failedCheck(raw) };
    show('review', viewData());
  } finally {
    log(`check end after ${Date.now() - started} ms`);
  }
}

/** What to show when the checks themselves broke. */
function failedCheck(raw) {
  const parsed = parseLink(raw);
  const findings = [{ id: 'check-error', severity: 'warn', message: 'Anti-Linkem hit a problem while checking this link, so it could not finish. Only open it if you trust it.' }];
  return { link: parsed?.href ?? raw, host: parsed ? cleanHost(parsed) : null, findings, verdict: 'suspicious', decision: 'review', seen: { count: 0, recurring: false, siteCount: 0 } };
}

async function runChecks(raw, ticket) {
  const host = parseLink(raw) ? cleanHost(parseLink(raw)) : null;
  const result = await evaluate(raw, {
    onStatus: (status) => show('checking', { link: raw, host, status }),
    cancelled: () => current !== ticket,
  });
  if (!result) return;
  current = { ticket, ...result };
  if (result.decision === 'open') return openLink(result.link);
  show(result.decision, viewData());
}

/**
 * A link clicked inside the browser, sent by the extension. Checked quietly: the
 * window only appears when the user has something to decide. A safe link goes back
 * to the browser, which opens it in the tab the click asked for.
 */
async function handleBrowserLink(raw, question) {
  log(`check start (browser) ${raw}`);
  let result;
  try {
    result = await evaluate(raw);
  } catch (error) {
    log(`check failed ${error?.stack ?? error}`);
    result = failedCheck(raw);
  }
  if (result.decision === 'open') {
    question.open(result.link);
    if (current?.question === question) hide(); // "Check again" came out fine
    return;
  }
  if (!question.listening) return; // the page was closed meanwhile
  if (current?.question !== question) closeQuestion();
  current = { ...result, question };
  question.setStage(result.decision);
  show(result.decision, viewData());
  // Windows keeps background apps behind the browser; this brings the window in front once.
  const window = getWindow();
  window.setAlwaysOnTop(true);
  window.focus();
  window.setAlwaysOnTop(false);
}

/** Tell the browser that the link on screen won't be opened. Does nothing for other links. */
function closeQuestion() {
  current?.question?.close();
}

/**
 * Run every check on a link, without any screens.
 * @returns {Promise<object|null>} null when cancelled() turned true on the way
 */
async function evaluate(raw, { onStatus = () => {}, cancelled = () => false } = {}) {
  const parsed = parseLink(raw);
  const host = parsed ? cleanHost(parsed) : null;
  onStatus('Checking the address…');

  // Offline checks first: these are instant.
  const quick = await checkLink(raw, { safeBrowsing: false, threatData: feeds.threatData });
  if (cancelled()) return null;

  const link = quick.url ?? raw;
  if (quick.url && quick.verdict !== 'dangerous' && host && isAllowed(host)) {
    log('site is on the always-allow list');
    recordCheck(history, { link, host, verdict: quick.verdict });
    markLetThrough(link, 'always allowed');
    return { link, host, findings: quick.findings, verdict: quick.verdict, decision: 'open', seen: { count: 0, recurring: false, siteCount: 0 } };
  }
  const findings = [...quick.findings];
  let vtKnown = false;
  let vtWorking = Boolean(settings.vtKey);
  let incomplete = false;

  // Online checks run side by side, each with a hard time limit.
  if (quick.verdict !== 'dangerous' && quick.url) {
    const sbKey = settings.sbKey || process.env.GOOGLE_SAFE_BROWSING_KEY;
    onStatus('Asking Google and VirusTotal…');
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
    if (cancelled()) return null;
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
  lastLink = { link, host, verdict, findings: shown };
  log(`decision ${decision}`);
  return { link, host, findings: shown, verdict, decision, seen };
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
  // Clicked in the browser and it's still waiting: it opens the link itself.
  if (current?.question && current.link === link && current.question.open(link)) {
    log('opening in the browser it was clicked in');
    return hide();
  }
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
// A Store app can't change this itself; Settings links to Windows' own switch instead.
const canRunOnStartup = () => process.platform === 'win32' && app.isPackaged && !FROM_STORE;

async function showSettings(notice) {
  const [browsers, runOnStartup] = await Promise.all([browsersWithIcons(), canRunOnStartup() ? runsOnStartup() : null]);
  show('settings', { notice, browsers, runOnStartup });
}

function showHistory(query = '') {
  show('history', { items: listHistory(history, { query }), query });
}

function reportLast(note = '') {
  if (!reported) return show('home', { notice: 'No link has been checked yet.' });
  const body = [
    `**Link (defanged):** \`${defang(reported.link)}\``,
    `**Anti-Linkem said:** ${reported.verdict}`,
    '',
    '**What happened:**',
    note || '_(no details given)_',
    '',
    '<sub>Sent from the Anti-Linkem app. Please do not click the link.</sub>',
  ].join('\n');
  const url = `${REPORT_URL}?${new URLSearchParams({ title: `Report: ${defang(reported.host ?? reported.link)}`, body, labels: 'link-report' })}`;
  if (!settings.browser?.path) return showSettings('Choose a browser first, so the report can open on GitHub.');
  openInBrowser(settings.browser.path, url).catch((error) => log(`browser failed: ${error.message}`));
  show('home', { notice: 'Report opened on GitHub. Thanks for helping everyone stay safe!' });
}

const actions = {
  ready: () => state,
  home: () => show('home'),
  extension: () => show('extension', { folder: EXTENSION_FOLDER }),
  openExtensionFolder: () => shell.openPath(EXTENSION_FOLDER),
  copyText: ({ text }) => clipboard.writeText(String(text)),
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
  recheck: () => {
    if (!current?.link) return;
    if (!current.question?.listening) return handleLink(current.link);
    show('checking', { link: current.link, host: current.host, status: 'Checking again…' });
    return handleBrowserLink(current.link, current.question);
  },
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
    closeQuestion();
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
  report: () => {
    // On a verdict screen, report that link: others may have been checked in the background since.
    reported = LINK_VIEWS.has(state.view) && current?.findings ? current : lastLink;
    show('report', reported ? { link: defang(reported.link), verdict: reported.verdict } : {});
  },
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
  checkForUpdate: () => updates.check(),
  installUpdate: () => updates.install(),
  makeDefault: () => {
    const storeId = FROM_STORE && storeAppId(process.execPath);
    const which = storeId ? `registeredAUMID=${encodeURIComponent(storeId)}` : `registeredAppUser=${encodeURIComponent(APP_NAME)}`;
    return shell.openExternal(`ms-settings:defaultapps?${which}`);
  },
  openStartupSettings: () => shell.openExternal('ms-settings:startupapps'),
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
  setTrayMenu();
  tray.on('click', () => show('home'));
}

function setTrayMenu() {
  const update = updates.state;
  tray.setContextMenu(
    Menu.buildFromTemplate([
      ...(update.status === 'ready' ? [{ label: `Restart and update to ${update.version}`, click: () => updates.install() }, { type: 'separator' }] : []),
      { label: 'Open Anti-Linkem', click: () => show('home') },
      { label: 'Report last link', click: () => actions.report() },
      { label: 'History', click: () => showHistory() },
      { label: 'Settings', click: () => showSettings() },
      { type: 'separator' },
      { label: 'Quit', click: () => app.quit() },
    ]),
  );
}
