// Talks to the Anti-Linkem app on this PC and opens tabs. The app does all the
// checking; nothing is ever sent anywhere except to 127.0.0.1 (this computer).
const APP = 'http://127.0.0.1:47615';

async function ask(path, body = {}) {
  try {
    const response = await fetch(`${APP}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return response.ok ? await response.json() : { status: 'offline' };
  } catch {
    return { status: 'offline' }; // the app isn't running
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
  check: ({ link }) => ask('/check', { link }),
  // The app holds each question for a few seconds, so this is asked repeatedly
  // while the user makes up their mind.
  wait: async ({ id, stage, how }, tab) => {
    const answer = await ask('/wait', { id, stage });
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
chrome.runtime.onInstalled.addListener(() => ask('/hello'));
chrome.runtime.onStartup.addListener(() => ask('/hello'));
