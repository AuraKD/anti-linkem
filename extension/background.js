// Talks to the Anti-Linkem app on this PC and opens tabs. The app does all the
// checking; nothing is ever sent anywhere except to 127.0.0.1 (this computer).
const APP = 'http://127.0.0.1:47615';
// Same as in manifest.json. Written here too because after an app update a browser
// can pair the new manifest with this script's old copy, even after a restart.
const VERSION = '0.2.0';

let openChecks = 0; // links a page is waiting on

async function ask(path, body = {}) {
  try {
    const response = await fetch(`${APP}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!response.ok) return { status: 'offline' };
    const answer = await response.json();
    if (answer.version && answer.version !== VERSION) reloadFor(answer.version);
    return answer;
  } catch {
    return { status: 'offline' }; // the app isn't running
  }
}

// The app brings this extension's files with it, so when the app was updated, the
// files on disk are newer than what is running. Load them, once per app version.
let reloading = false;
async function reloadFor(version) {
  if (reloading) return;
  reloading = true;
  const { reloadedFor } = await chrome.storage.local.get('reloadedFor');
  if (reloadedFor === version) return; // didn't help: this copy isn't the one in the app's folder
  while (openChecks > 0) await new Promise((resolve) => setTimeout(resolve, 500));
  await chrome.storage.local.set({ reloadedFor: version });
  setTimeout(() => chrome.runtime.reload(), 500); // let the last answer reach its page
}

// Pages that are already open keep no script, or a dead one, after an install or
// a reload. Give them a working one, so their links are checked without a refresh.
async function coverOpenTabs() {
  const files = chrome.runtime.getManifest().content_scripts[0].js;
  for (const tab of await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] })) {
    chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files, injectImmediately: true }).catch(() => {}); // e.g. the web store
  }
}

async function openTab(link, how, tab) {
  if (!/^https?:\/\//i.test(link)) return;
  if (how === 'whole-tab') await chrome.tabs.update(tab.id, { url: link });
  else if (how !== 'here') {
    const placed = { url: link, active: how !== 'background-tab' };
    // Next to the page it came from, unless that page has been closed meanwhile.
    await chrome.tabs.create({ ...placed, windowId: tab.windowId, openerTabId: tab.id, index: tab.index + 1 }).catch(() => chrome.tabs.create(placed));
  }
}

const handlers = {
  check: async ({ link }) => {
    openChecks++;
    const answer = await ask('/check', { link });
    if (answer.status !== 'waiting') openChecks--;
    return answer;
  },
  // The app holds each question for a few seconds, so this is asked repeatedly
  // while the user makes up their mind.
  wait: async ({ id, stage, how }, tab) => {
    const answer = await ask('/wait', { id, stage });
    if (answer.status !== 'waiting') openChecks = Math.max(0, openChecks - 1);
    if (answer.status === 'open') await openTab(answer.url, how, tab);
    return answer;
  },
  open: ({ link, how }, tab) => openTab(link, how, tab),
  hello: () => ask('/hello'),
};

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  const handler = handlers[message?.type];
  if (!handler || sender.id !== chrome.runtime.id) return false;
  Promise.resolve(handler(message, sender.tab)).then(reply, () => reply({ status: 'offline' }));
  return true; // the reply comes later
});

// Tell the app the extension is there, so its Settings can say so.
chrome.runtime.onInstalled.addListener(() => {
  coverOpenTabs();
  ask('/hello');
});
chrome.runtime.onStartup.addListener(() => ask('/hello'));
