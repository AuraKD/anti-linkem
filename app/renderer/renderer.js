// Draws whichever screen the main process asks for. Links and findings are
// inserted as plain text (never as HTML), so a crafted link can't inject anything.

const api = window.antiLinkem;
const root = document.getElementById('app');

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on')) el.addEventListener(key.slice(2).toLowerCase(), value);
    else if (key === 'className') el.className = value;
    else if (key === 'value') el.value = value;
    else if (key === 'checked') el.checked = Boolean(value);
    else el.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const act = (name, payload) => () => api.action(name, payload);
const button = (label, name, payload, className) => h('button', { className, onClick: act(name, payload) }, label);

function findingsList(findings = []) {
  const order = { danger: 0, warn: 1, info: 2 };
  const sorted = [...findings].sort((a, b) => order[a.severity] - order[b.severity]);
  if (sorted.length === 0) return h('p', { className: 'muted' }, 'Nothing suspicious found.');
  return h('ul', { className: 'findings' }, sorted.map((f) => h('li', { className: f.severity }, f.message)));
}

function seenLine(seen) {
  if (!seen) return null;
  const text = seen.count <= 1 ? 'First time Anti-Linkem has seen this link.' : `Seen ${seen.count} times before on this PC.`;
  return h('p', { className: 'seen' }, text, seen.recurring ? h('span', { className: 'tag' }, 'RECURRING') : null);
}

function linkBlock(state) {
  return [h('div', { className: 'host' }, state.host ?? 'Unreadable link'), h('div', { className: 'link' }, state.displayLink ?? state.link ?? '')];
}

const views = {
  checking: (s) => [
    h('div', { className: 'banner blue' }, h('div', { className: 'spinner' }), h('h1', {}, 'Checking link…'), h('p', {}, 'The link is not being opened.')),
    ...linkBlock(s),
    h('div', { className: 'buttons' }, button('Cancel', 'cancel')),
  ],

  block: (s) => [
    h('div', { className: 'banner red' }, h('h1', {}, 'Dangerous link closed'), h('p', {}, 'Anti-Linkem stopped this link before it opened. Nothing reached your browser.')),
    ...linkBlock(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons' }, button('OK', 'cancel', null, 'primary'), button('Copy (safe form)', 'copy'), button('Report a mistake', 'report')),
  ],

  review: (s) => [
    h('div', { className: 'banner amber' }, h('h1', {}, 'Suspicious link'), h('p', {}, 'Some things about this link look risky. Read the reasons before opening it.')),
    ...linkBlock(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons' }, button('Don’t open', 'cancel', null, 'primary'), button('Open anyway', 'open'), button('Copy link', 'copy'), button('Block this site', 'blockSite', null, 'danger')),
  ],

  unknown: (s) => [
    h('div', { className: 'banner blue' }, h('h1', {}, 'Unidentified link'), h('p', {}, 'Nobody has checked this link before, so Anti-Linkem can’t tell if it’s safe. Want VirusTotal to scan it?')),
    ...linkBlock(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('p', { className: 'notice' }, 'VirusTotal’s servers visit the link, not your PC. Scanned links become visible to other VirusTotal users, so don’t scan private links like password resets.'),
    h('div', { className: 'buttons' }, button('Scan with VirusTotal', 'scan', null, 'primary'), button('Open anyway', 'open'), button('Cancel', 'cancel')),
  ],

  scanning: (s) => [
    h('div', { className: 'banner blue' }, h('div', { className: 'spinner' }), h('h1', {}, 'Scanning with VirusTotal'), h('p', {}, s.status ?? 'Working…')),
    ...linkBlock(s),
    h('p', { className: 'muted' }, 'This usually takes under a minute.'),
    h('div', { className: 'buttons' }, button('Cancel', 'cancel')),
  ],

  safe: (s) => [
    h('div', { className: 'banner green' }, h('h1', {}, 'No known threats found'), h('p', {}, 'No check flagged this link. No checker catches everything, so stay alert.')),
    ...linkBlock(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons' }, button('Open', 'open', null, 'primary'), button('Cancel', 'cancel')),
  ],

  home: (s) => {
    const input = h('input', { type: 'text', placeholder: 'Paste a link to check…' });
    const check = () => api.action('check', { link: input.value });
    input.addEventListener('keydown', (e) => e.key === 'Enter' && check());
    return [
      h('h2', {}, 'Anti-Linkem'),
      s.notice ? h('p', { className: 'notice' }, s.notice) : null,
      h('section', {}, input, h('div', { className: 'buttons' }, h('button', { className: 'primary', onClick: check }, 'Check link'))),
      h('section', {},
        h('p', { className: 'muted' }, 'To check every link you click, make Anti-Linkem your default browser, then pick where safe links should open.'),
        h('div', { className: 'buttons' }, button('Make Anti-Linkem my default browser', 'makeDefault'), button('Settings', 'settings'))),
      s.settings && !s.settings.browser ? h('p', { className: 'notice' }, 'You haven’t chosen a browser for safe links yet. Open Settings to pick one.') : null,
      h('section', {}, h('h2', {}, 'Recent'), recentTable(s.recent ?? []), h('div', { className: 'buttons' }, button('Full history', 'history'), button('Report last link', 'report'))),
    ];
  },

  history: (s) => {
    const search = h('input', { type: 'text', placeholder: 'Search history…', value: s.query ?? '' });
    search.addEventListener('keydown', (e) => e.key === 'Enter' && api.action('history', { query: search.value }));
    return [
      h('nav', {}, button('← Back', 'home')),
      h('h2', {}, 'History'),
      h('p', { className: 'muted' }, 'Kept only on this PC. Links that keep coming back are tagged RECURRING.'),
      search,
      historyTable(s.items ?? []),
      h('div', { className: 'buttons' }, button('Clear history', 'clearHistory', null, 'danger')),
    ];
  },

  settings: (s) => {
    const set = s.settings ?? {};
    const browserSelect = h('select', {}, h('option', { value: '' }, set.browser ? `Current: ${set.browser.name}` : 'Choose a browser…'),
      (s.browsers ?? []).map((b, i) => h('option', { value: String(i) }, b.name)));
    const autoOpen = h('input', { type: 'checkbox', checked: set.autoOpenSafe });
    const vtKey = h('input', { type: 'password', placeholder: set.vtKeySet ? 'Saved (type to replace)' : 'Paste your free VirusTotal API key' });
    const sbKey = h('input', { type: 'password', placeholder: set.sbKeySet ? 'Saved (type to replace)' : 'Paste your Google Safe Browsing API key' });
    const save = () => {
      const chosen = (s.browsers ?? [])[Number(browserSelect.value)];
      const changes = { autoOpenSafe: autoOpen.checked };
      if (browserSelect.value !== '' && chosen) changes.browser = chosen;
      if (vtKey.value) changes.vtKey = vtKey.value;
      if (sbKey.value) changes.sbKey = sbKey.value;
      api.action('saveSettings', changes);
    };
    return [
      h('nav', {}, button('← Back', 'home')),
      h('h2', {}, 'Settings'),
      s.notice ? h('p', { className: 'notice' }, s.notice) : null,
      h('label', {}, 'Open safe links in', browserSelect, h('button', { className: 'small', onClick: act('pickBrowserFile') }, 'Browse for a browser…')),
      h('label', { className: 'row' }, autoOpen, 'Open safe links straight away (only stop for risky ones)'),
      h('label', {}, 'VirusTotal API key (optional, enables reports and scans of unknown links)', vtKey),
      h('label', {}, 'Google Safe Browsing API key', sbKey),
      h('p', { className: 'muted' }, 'Keys are encrypted and stored only on this PC.'),
      (set.blocked ?? []).length
        ? h('section', {}, h('h2', {}, 'Sites you blocked'), h('table', {}, set.blocked.map((domain) => h('tr', {}, h('td', { className: 'url' }, domain), h('td', {}, button('Unblock', 'unblockSite', { domain }, 'small'))))))
        : null,
      h('p', { className: 'muted' }, set.feedsUpdated ? `Threat lists updated ${new Date(set.feedsUpdated).toLocaleString()}.` : 'Threat lists will update when you’re online.'),
      h('div', { className: 'buttons' }, h('button', { className: 'primary', onClick: save }, 'Save'), button('Make Anti-Linkem my default browser', 'makeDefault')),
    ];
  },

  report: (s) => {
    if (!s.link) return [h('nav', {}, button('← Back', 'home')), h('p', {}, 'No link has been checked yet.')];
    const note = h('textarea', { placeholder: 'What happened? (optional)' });
    return [
      h('nav', {}, button('← Back', 'home')),
      h('h2', {}, 'Report the last link'),
      h('p', { className: 'muted' }, 'This opens a report on the Anti-Linkem GitHub page so the link can be double-checked and added to the blocklist. The link is shown in a safe, unclickable form.'),
      h('div', { className: 'link' }, s.link),
      h('p', {}, `Anti-Linkem said: ${s.verdict}`),
      note,
      h('div', { className: 'buttons' }, h('button', { className: 'primary', onClick: () => api.action('sendReport', { note: note.value }) }, 'Send report')),
    ];
  },
};

// Dangerous links are always shown in an unclickable form.
const shown = (item) => (item.lastVerdict === 'dangerous' ? item.url.replace(/^http/i, 'hxxp').replace(/\./g, '[.]') : item.url);

function verdictTag(verdict) {
  if (verdict === 'dangerous') return h('span', { className: 'tag red' }, 'DANGEROUS');
  if (verdict === 'suspicious') return h('span', { className: 'tag' }, 'SUSPICIOUS');
  return h('span', { className: 'tag green' }, 'OK');
}

function recentTable(items) {
  if (items.length === 0) return h('p', { className: 'muted' }, 'No links checked yet.');
  return h('table', {}, items.map((item) => h('tr', {}, h('td', { className: 'url' }, shown(item)), h('td', {}, verdictTag(item.lastVerdict), item.recurring ? h('span', { className: 'tag' }, 'RECURRING') : null))));
}

function historyTable(items) {
  if (items.length === 0) return h('p', { className: 'muted' }, 'Nothing here yet.');
  return h('table', {}, items.map((item) => h('tr', {},
    h('td', { className: 'url' }, shown(item)),
    h('td', {}, verdictTag(item.lastVerdict), item.recurring ? h('span', { className: 'tag' }, 'RECURRING') : null, h('div', { className: 'muted' }, `${item.count}× · ${new Date(item.lastSeen).toLocaleDateString()}`)),
    h('td', {}, button('Delete', 'deleteHistory', { link: item.url }, 'small')),
  )));
}

function render(state) {
  const view = views[state?.view] ?? views.home;
  root.replaceChildren(...view(state ?? {}).flat().filter(Boolean));
}

api.onState(render);
api.action('ready').then(render);
