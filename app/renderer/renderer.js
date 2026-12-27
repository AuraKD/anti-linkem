// Draws whichever screen the main process asks for. Links and findings are
// inserted as plain text (never as HTML), so a crafted link can't inject anything.

const api = window.antiLinkem;
const root = document.getElementById('app');
const SVG_NS = 'http://www.w3.org/2000/svg';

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

// Small line icons for the verdict screens, drawn from fixed path data.
const ICONS = {
  block: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'M9.5 9.5l5 5', 'M14.5 9.5l-5 5'],
  review: ['M12 4l9 16H3z', 'M12 10v4', 'M12 17v.5'],
  unknown: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7', 'M12 17v.5'],
  safe: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'M8.5 12l2.5 2.5 4.5-5'],
};

function icon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  for (const d of ICONS[name]) {
    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', d);
    svg.append(path);
  }
  return svg;
}

const act = (name, payload) => () => api.action(name, payload);
const button = (label, name, payload, className) => h('button', { className, onClick: act(name, payload) }, label);

function header(view) {
  const tab = (label, name, views) => h('button', { className: views.includes(view) ? 'active' : null, onClick: act(name) }, label);
  return h('header', {},
    h('img', { className: 'header-spider', src: 'spider.png', alt: '' }),
    h('img', { className: 'wordmark-img', src: 'lettering.png', alt: 'Anti-Linkem' }),
    h('nav', {}, tab('Home', 'home', ['home', 'report']), tab('History', 'history', ['history']), tab('Settings', 'settings', ['settings', 'guide', 'extension'])));
}

function hero(color, iconName, title, text) {
  return h('div', { className: `hero ${color}` },
    h('div', { className: 'badge' }, iconName === 'spinner' ? h('div', { className: 'spinner' }) : icon(iconName)),
    h('h1', {}, title),
    text ? h('p', {}, text) : null);
}

function findingsList(findings = []) {
  const order = { danger: 0, warn: 1, info: 2 };
  const sorted = [...findings].sort((a, b) => order[a.severity] - order[b.severity]);
  if (sorted.length === 0) return null;
  return h('ul', { className: 'findings' }, sorted.map((f) => h('li', { className: f.severity }, f.message)));
}

function seenLine(seen) {
  if (!seen) return null;
  const text = seen.count <= 1 ? 'First time Anti-Linkem has seen this link.' : `Seen ${seen.count} times on this PC.`;
  return h('p', { className: 'seen' }, text, seen.recurring ? h('span', { className: 'tag amber' }, 'RECURRING') : null);
}

function target(state) {
  return h('div', { className: 'target' }, h('div', { className: 'host' }, state.host ?? 'Unreadable link'), h('div', { className: 'link' }, state.displayLink ?? state.link ?? ''));
}

// ---------- app updates ----------

let current = {}; // the screen being shown

// On the screens that aren't about a link: an offer to restart once an update is ready.
function updateBar({ view, update }) {
  const offer = update?.status === 'ready' && ['home', 'history', 'settings'].includes(view ?? 'home');
  return h('div', { id: 'update-bar', className: 'update-bar', hidden: !offer },
    offer ? [h('span', {}, `Version ${update.version} is ready to install.`), button('Restart and update', 'installUpdate', null, 'primary small')] : null);
}

function updateCard({ appVersion, update = {} }) {
  const text = {
    off: 'This copy runs from source, so it doesn’t update itself. Use git pull instead.',
    store: 'The Microsoft Store keeps Anti-Linkem up to date.',
    idle: 'New versions download by themselves.',
    checking: 'Looking for a new version…',
    current: 'You have the newest version.',
    downloading: `Downloading version ${update.version}… ${update.percent ?? 0}%`,
    ready: `Version ${update.version} is ready. Your settings, keys and history are kept.`,
    error: 'Couldn’t get updates right now. Anti-Linkem will try again later.',
  }[update.status];
  const canCheck = ['idle', 'current', 'error'].includes(update.status);
  return h('div', { id: 'update-card', className: 'card' },
    h('h2', {}, 'UPDATES', h('span', { className: 'tag' }, `VERSION ${appVersion}`)),
    h('p', { className: 'muted' }, text),
    canCheck ? h('div', { className: 'buttons' }, button('Check for updates', 'checkForUpdate', null, 'small')) : null,
    update.status === 'ready' ? h('div', { className: 'buttons' }, button('Restart and update', 'installUpdate', null, 'primary small')) : null);
}

// Redraw only these parts, so typing and scrolling aren't interrupted.
function onUpdate(update) {
  current = { ...current, update };
  document.getElementById('update-bar')?.replaceWith(updateBar(current));
  document.getElementById('update-card')?.replaceWith(updateCard(current));
}

const GUIDES = {
  google: {
    title: 'Get your Google Safe Browsing key',
    intro: 'Free, about 5 minutes. Lets Anti-Linkem check links against Google’s list of phishing and malware sites.',
    steps: [
      {
        title: 'Turn on Safe Browsing',
        text: 'Sign in with any Google account. If Google asks you to create a project, give it any name. Then click the big Enable button.',
        image: 'img/enable.svg',
        link: ['Open the Safe Browsing page', 'https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com'],
      },
      {
        title: 'Create your key',
        text: 'Click “+ Create credentials”, then “API key”. Copy the key that appears. It starts with AIza.',
        image: 'img/credentials.svg',
        link: ['Open Credentials', 'https://console.cloud.google.com/apis/credentials'],
      },
      {
        title: 'Lock it, then paste it here',
        text: 'Click your new key. Under “API restrictions”, choose “Restrict key”, tick only Safe Browsing API and click Save. Then paste the key below.',
        image: 'img/restrict.svg',
        paste: 'sbKey',
      },
    ],
  },
  virustotal: {
    title: 'Get your VirusTotal key',
    intro: 'Free, about 2 minutes. Lets Anti-Linkem read reports from dozens of security engines and scan links nobody has checked before.',
    steps: [
      { title: 'Create a free account', text: 'Sign up and confirm your email address.', link: ['Open VirusTotal sign-up', 'https://www.virustotal.com/gui/join-us'] },
      { title: 'Copy your key', text: 'Open your API key page (or click your profile picture, then “API key”). The key is 64 letters and numbers.', link: ['Open my API key', 'https://www.virustotal.com/gui/my-apikey'] },
      { title: 'Paste it here', text: 'The free key allows 4 lookups a minute and 500 a day, which is plenty for one person.', paste: 'vtKey' },
    ],
  },
};

// Paste a key, test it and save it, all in one place.
function keyBox(which, field, placeholder) {
  const input = h('input', { type: 'password', placeholder });
  const result = h('p', { className: 'result' });
  const test = async () => {
    result.className = 'result';
    result.textContent = 'Testing…';
    const outcome = await api.action('testKey', { which, key: input.value });
    result.textContent = outcome?.message ?? 'Test failed.';
    result.className = outcome?.ok ? 'result ok' : 'result bad';
    return outcome?.ok;
  };
  const save = async () => {
    if (!input.value) return test();
    if (await test()) {
      await api.action('saveSettings', { [field]: input.value, quiet: true });
      result.textContent = 'Saved! Anti-Linkem will use this key from now on.';
    }
  };
  return h('div', { className: 'card' }, input, h('div', { className: 'buttons' }, h('button', { className: 'primary', onClick: save }, 'Test and save'), h('button', { onClick: test }, 'Test only')), result);
}

function keyWarning() {
  return h('div', { className: 'warning' },
    h('h3', {}, 'KEEP YOUR KEY PRIVATE'),
    h('p', {}, h('strong', {}, 'Do not show this key or share it with anyone, under any circumstances.'), ' Only paste it into Anti-Linkem.'),
    h('p', { className: 'muted' }, 'If someone else gets your key:'),
    h('ul', { className: 'risks' },
      h('li', {}, 'They can use up your free daily limit, so Anti-Linkem stops checking your links.'),
      h('li', {}, 'Anything they do with it counts as you. Misuse can get your key blocked or your Google or VirusTotal account suspended.'),
      h('li', {}, 'If billing is turned on in your Google Cloud account and the key isn’t restricted, they could run up charges on your account.'),
      h('li', {}, 'With a VirusTotal key they can post comments and votes under your name.')),
    h('p', { className: 'muted' }, 'If you think your key was seen by anyone, delete it straight away and make a new one.'));
}

const views = {
  checking: (s) => [
    hero('mono', 'spinner', 'Checking link', s.status ?? 'The link is not being opened.'),
    target(s),
    h('div', { className: 'buttons center' }, button('Let it through', 'letThrough'), button('Cancel', 'cancel')),
  ],

  block: (s) => [
    hero('red', 'block', 'Dangerous link closed', 'Anti-Linkem stopped this link before it opened. Nothing reached your browser.'),
    target(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons center' }, button('OK', 'cancel', null, 'primary'), button('Copy safe version', 'copy'), button('Report a mistake', 'report'), button('Let it through…', 'letThrough', null, 'danger')),
  ],

  review: (s) => [
    hero('amber', 'review', 'Suspicious link', 'Some things about this link look risky. Read why before opening it.'),
    target(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons center' }, button('Don’t open', 'cancel', null, 'primary'), button('Let it through', 'letThrough'), button('Always allow this site', 'allowSite'), button('Copy link', 'copy'), button('Block this site', 'blockSite', null, 'danger')),
  ],

  unknown: (s) => [
    hero('mono', 'unknown', 'Unidentified link', 'Nobody has checked this link before, so Anti-Linkem can’t tell if it’s safe.'),
    target(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('p', { className: 'notice' }, 'A VirusTotal scan visits the link from VirusTotal’s servers, never your PC. Scanned links become visible to other VirusTotal users, so don’t scan private links like password resets.'),
    h('div', { className: 'buttons center' }, button('Scan with VirusTotal', 'scan', null, 'primary'), button('Let it through', 'letThrough'), button('Always allow this site', 'allowSite'), button('Cancel', 'cancel')),
  ],

  scanning: (s) => [
    hero('mono', 'spinner', 'Scanning with VirusTotal', s.status ?? 'Working…'),
    target(s),
    h('p', { className: 'muted center' }, 'This usually takes under a minute.'),
    h('div', { className: 'buttons center' }, button('Let it through', 'letThrough'), button('Cancel', 'cancel')),
  ],

  safe: (s) => [
    hero('green', 'safe', 'No known threats', 'No check flagged this link. No checker catches everything, so stay alert.'),
    target(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons center' }, button('Open', 'open', null, 'primary'), button('Always allow this site', 'allowSite'), button('Cancel', 'cancel')),
  ],

  incomplete: (s) => [
    hero('amber', 'review', 'Couldn’t fully check this link', 'Google and VirusTotal didn’t give an answer. The offline checks found nothing, but that’s not a full check.'),
    target(s),
    findingsList(s.findings),
    seenLine(s.seen),
    h('div', { className: 'buttons center' }, button('Don’t open', 'cancel', null, 'primary'), button('Check again', 'recheck'), button('Let it through', 'letThrough'), button('Always allow this site', 'allowSite')),
  ],

  confirmDanger: (s) => [
    hero('red', 'block', 'Open a dangerous link?', 'Anti-Linkem found serious problems with this link. Opening it could expose your IP address, accounts or PC.'),
    target(s),
    findingsList(s.findings),
    h('div', { className: 'buttons center' }, button('Go back', 'backToVerdict', null, 'primary'), button('I understand the risk, open it', 'letThroughDanger', null, 'danger')),
  ],

  home: (s) => {
    const input = h('input', { type: 'text', placeholder: 'Paste a link to check' });
    const check = () => input.value.trim() && api.action('check', { link: input.value });
    input.addEventListener('keydown', (e) => e.key === 'Enter' && check());
    const set = s.settings ?? {};
    const setup = [];
    if (!set.browser) setup.push(h('p', {}, 'Choose which browser safe links open in.'), h('div', { className: 'buttons' }, button('Choose browser', 'settings', null, 'small')));
    if (!set.sbKeySet || !set.vtKeySet) {
      setup.push(h('p', {}, 'Add your free keys for much stronger checks.'),
        h('div', { className: 'buttons' },
          !set.sbKeySet ? button('Set up Google key', 'guide', { which: 'google' }, 'small') : null,
          !set.vtKeySet ? button('Set up VirusTotal key', 'guide', { which: 'virustotal' }, 'small') : null));
    }
    return [
      h('img', { className: 'home-logo', src: 'logo-full.png', alt: 'Anti-Linkem' }),
      s.notice ? h('p', { className: 'notice' }, s.notice) : null,
      h('div', { className: 'urlbar' }, input, h('button', { onClick: check }, 'Check')),
      setup.length ? h('div', { className: 'notice' }, ...setup) : null,
      h('div', { className: 'card' },
        h('h2', {}, 'CHECK EVERY LINK YOU CLICK'),
        h('p', { className: 'muted' }, 'Make Anti-Linkem your default browser. Links from Discord, Steam and everywhere else come here first.'),
        h('div', { className: 'buttons' }, button('Make Anti-Linkem my default browser', 'makeDefault', null, 'primary'))),
      h('div', { className: 'card' },
        h('h2', {}, 'RECENT'),
        recentTable(s.recent ?? []),
        h('div', { className: 'buttons' }, button('Full history', 'history', null, 'small'), button('Report last link', 'report', null, 'small'))),
    ];
  },

  history: (s) => {
    const search = h('input', { type: 'text', placeholder: 'Search history', value: s.query ?? '' });
    search.addEventListener('keydown', (e) => e.key === 'Enter' && api.action('history', { query: search.value }));
    return [
      h('h2', {}, 'HISTORY'),
      h('p', { className: 'muted' }, 'Kept only on this PC. Links that keep coming back are tagged RECURRING.'),
      search,
      h('div', { className: 'card' }, historyTable(s.items ?? [])),
      h('div', { className: 'buttons' }, button('Clear history', 'clearHistory', null, 'danger small')),
    ];
  },

  settings: (s) => {
    const set = s.settings ?? {};
    const autoOpen = h('input', { type: 'checkbox', checked: set.autoOpenSafe, onChange: (e) => api.action('saveSettings', { autoOpenSafe: e.target.checked }) });
    const keyRow = (title, isSet, which) => {
      const result = h('p', { className: 'result' });
      const testSaved = async () => {
        result.className = 'result';
        result.textContent = 'Testing…';
        const outcome = await api.action('testKey', { which });
        result.textContent = outcome?.message ?? 'Test failed.';
        result.className = outcome?.ok ? 'result ok' : 'result bad';
      };
      return h('div', { className: 'card' },
        h('h2', {}, title, isSet ? h('span', { className: 'tag green' }, 'ADDED') : h('span', { className: 'tag' }, 'NOT ADDED')),
        h('div', { className: 'buttons' },
          button(isSet ? 'Replace key' : 'Add key (step by step)', 'guide', { which }, isSet ? 'small' : 'primary small'),
          isSet ? h('button', { className: 'small', onClick: testSaved }, 'Test saved key') : null),
        result);
    };
    return [
      h('h2', {}, 'SETTINGS'),
      s.notice ? h('p', { className: 'notice' }, s.notice) : null,
      browserPicker(s.browsers ?? [], set.browser),
      h('div', { className: 'card' }, h('label', { className: 'row' }, autoOpen, 'Open safe links straight away (only stop for risky ones)')),
      typeof s.runOnStartup === 'boolean'
        ? h('div', { className: 'card' }, h('label', { className: 'row' },
            h('input', { type: 'checkbox', checked: s.runOnStartup, onChange: (e) => api.action('setRunOnStartup', { on: e.target.checked }) }),
            'Run Anti-Linkem when Windows starts (quietly, in the tray)'))
        : null,
      set.fromStore
        ? h('div', { className: 'card' },
            h('h2', {}, 'RUN WHEN WINDOWS STARTS'),
            h('p', { className: 'muted' }, 'Turn on Anti-Linkem in Windows’ list of startup apps. It starts quietly, in the tray.'),
            h('div', { className: 'buttons' }, button('Open startup apps', 'openStartupSettings', null, 'small')))
        : null,
      h('div', { className: 'card' },
        h('h2', {}, 'LINKS INSIDE YOUR BROWSER', set.extensionSeen ? h('span', { className: 'tag green' }, 'ADDED') : h('span', { className: 'tag' }, 'NOT ADDED')),
        h('p', { className: 'muted' }, 'Checks links you click on web pages, like the ones under a YouTube video, before they open. Works in Chrome, Edge, Brave and Opera.'),
        h('div', { className: 'buttons' }, button(set.extensionSeen ? 'Add to another browser' : 'Add to my browser (step by step)', 'extension', null, set.extensionSeen ? 'small' : 'primary small'))),
      keyRow('GOOGLE SAFE BROWSING KEY', set.sbKeySet, 'google'),
      keyRow('VIRUSTOTAL KEY (OPTIONAL)', set.vtKeySet, 'virustotal'),
      updateCard(s),
      (set.allowed ?? []).length
        ? h('div', { className: 'card' }, h('h2', {}, 'SITES YOU ALWAYS ALLOW'), h('p', { className: 'muted' }, 'Links to these sites open straight away unless they’re on a danger list.'), h('table', {}, set.allowed.map((domain) => h('tr', {}, h('td', { className: 'url' }, domain), h('td', { className: 'meta' }, button('Remove', 'disallowSite', { domain }, 'small'))))))
        : null,
      (set.blocked ?? []).length
        ? h('div', { className: 'card' }, h('h2', {}, 'SITES YOU BLOCKED'), h('table', {}, set.blocked.map((domain) => h('tr', {}, h('td', { className: 'url' }, domain), h('td', { className: 'meta' }, button('Unblock', 'unblockSite', { domain }, 'small'))))))
        : null,
      h('p', { className: 'muted' }, set.feedsUpdated ? `Threat lists updated ${new Date(set.feedsUpdated).toLocaleString()}.` : 'Threat lists update automatically when you’re online.'),
      h('div', { className: 'buttons' }, button('Make Anti-Linkem my default browser', 'makeDefault'), button('Open log folder', 'openLogs')),
    ];
  },

  extension: (s) => {
    const copy = (label, text) => h('button', { className: 'small', onClick: (e) => (api.action('copyText', { text }), (e.target.textContent = 'Copied')) }, label);
    const step = (title, text, ...rest) => h('li', {}, h('h3', {}, title), h('p', {}, text), ...rest);
    return [
      h('h2', {}, 'CHECK LINKS INSIDE YOUR BROWSER'),
      h('p', { className: 'muted' }, 'Takes about a minute. Do this once in each browser you use.'),
      s.settings?.extensionSeen ? h('p', { className: 'notice' }, 'Connected. Anti-Linkem has heard from the extension.') : null,
      h('ol', { className: 'steps' },
        step('Open the extensions page', 'Copy this address and paste it into your browser’s address bar. It works in Chrome, Edge, Brave and Opera.',
          h('div', { className: 'link' }, 'chrome://extensions'), h('div', { className: 'buttons' }, copy('Copy address', 'chrome://extensions'))),
        step('Turn on Developer mode', 'It’s a switch on that page. It’s needed because Anti-Linkem isn’t in the Chrome Web Store yet.'),
        step('Click “Load unpacked”', 'Paste this folder into the box at the bottom of the window that opens, then click “Select Folder”.',
          h('div', { className: 'link' }, s.folder), h('div', { className: 'buttons' }, copy('Copy folder', s.folder), button('Show folder', 'openExtensionFolder', null, 'small')))),
      h('p', { className: 'muted' }, 'Anti-Linkem has to be running for this to work. If it isn’t, the browser asks you before opening a link that wasn’t checked.'),
      h('div', { className: 'buttons' }, button('Done', 'settings', null, 'primary')),
    ];
  },

  guide: (s) => {
    const which = s.which === 'virustotal' ? 'virustotal' : 'google';
    const guide = GUIDES[which];
    return [
      h('h2', {}, guide.title.toUpperCase()),
      h('p', { className: 'muted' }, guide.intro),
      h('ol', { className: 'steps' }, guide.steps.map((step) => h('li', {},
        h('h3', {}, step.title),
        h('p', {}, step.text),
        step.image ? h('img', { className: 'illustration', src: step.image, alt: '' }) : null,
        step.image ? h('span', { className: 'caption' }, 'Simplified picture. The real page may look a little different.') : null,
        step.link ? h('div', { className: 'buttons' }, button(step.link[0], 'openGuideLink', { url: step.link[1] }, 'primary small')) : null,
        step.paste ? keyBox(which, step.paste, which === 'virustotal' ? 'Paste your VirusTotal key' : 'Paste your key (starts with AIza)') : null))),
      keyWarning(),
      h('div', { className: 'buttons' }, button('Done', 'settings', null, 'primary'), button('Open the full guide online', 'openGuideLink', { url: 'https://github.com/AuraKD/anti-linkem/blob/main/docs/api-keys.md' })),
    ];
  },

  report: (s) => {
    if (!s.link) return [h('p', { className: 'muted' }, 'No link has been checked yet.')];
    const note = h('textarea', { placeholder: 'What happened? (optional)' });
    return [
      h('h2', {}, 'REPORT THE LAST LINK'),
      h('p', { className: 'muted' }, 'This opens a report on the Anti-Linkem GitHub page so the link can be double-checked and added to the blocklist. The link is shown in a safe, unclickable form.'),
      h('div', { className: 'target' }, h('div', { className: 'link' }, s.link), h('div', {}, `Anti-Linkem said: ${s.verdict}`)),
      note,
      h('div', { className: 'buttons' }, h('button', { className: 'primary', onClick: () => api.action('sendReport', { note: note.value }) }, 'Send report')),
    ];
  },
};

// Click a browser to choose it. Saved straight away.
function browserPicker(browsers, current) {
  const isCurrent = (b) => current && current.path.toLowerCase() === b.path.toLowerCase();
  return h('div', { className: 'card' },
    h('h2', {}, 'OPEN SAFE LINKS IN'),
    browsers.length === 0
      ? h('p', { className: 'muted' }, 'No browsers found automatically. Use “Another browser…” to choose one.')
      : h('div', { className: 'browser-grid' }, browsers.map((b) =>
          h('button', { className: `browser${isCurrent(b) ? ' chosen' : ''}`, title: b.path, onClick: () => api.action('saveSettings', { browser: { name: b.name, path: b.path } }) },
            b.icon ? h('img', { src: b.icon, alt: '' }) : h('span', { className: 'noicon' }, b.name.slice(0, 1)),
            h('span', {}, b.name),
            isCurrent(b) ? h('span', { className: 'tag' }, 'CHOSEN') : null))),
    current && !browsers.some(isCurrent) ? h('p', { className: 'muted' }, `Current: ${current.name}`) : null,
    h('div', { className: 'buttons' }, button('Another browser…', 'pickBrowserFile', null, 'small')));
}

// Dangerous links are always shown in an unclickable form.
const shown = (item) => (item.lastVerdict === 'dangerous' ? item.url.replace(/^http/i, 'hxxp').replace(/\./g, '[.]') : item.url);

function verdictTag(verdict) {
  if (verdict === 'dangerous') return h('span', { className: 'tag red' }, 'DANGEROUS');
  if (verdict === 'suspicious') return h('span', { className: 'tag amber' }, 'SUSPICIOUS');
  if (verdict === 'unchecked') return h('span', { className: 'tag' }, 'NOT CHECKED');
  return h('span', { className: 'tag green' }, 'OK');
}

function recentTable(items) {
  if (items.length === 0) return h('p', { className: 'muted' }, 'No links checked yet.');
  return h('table', {}, items.map((item) => h('tr', {}, h('td', { className: 'url' }, shown(item)), h('td', { className: 'meta' }, verdictTag(item.lastVerdict), item.recurring ? h('span', { className: 'tag amber' }, 'RECURRING') : null))));
}

function historyTable(items) {
  if (items.length === 0) return h('p', { className: 'muted' }, 'Nothing here yet.');
  return h('table', {}, items.map((item) => h('tr', {},
    h('td', { className: 'url' }, shown(item), h('div', { className: 'muted' }, `${item.count}× · last ${new Date(item.lastSeen).toLocaleDateString()}`)),
    h('td', { className: 'meta' }, verdictTag(item.lastVerdict), item.letThrough ? h('span', { className: 'tag' }, item.lastAction === 'always allowed' ? 'ALLOWED SITE' : 'LET THROUGH') : null, item.recurring ? h('span', { className: 'tag amber' }, 'RECURRING') : null),
    h('td', { className: 'meta' }, button('Delete', 'deleteHistory', { link: item.url }, 'small')),
  )));
}

function render(state) {
  current = state ?? {};
  const view = views[state?.view] ?? views.home;
  root.replaceChildren(header(state?.view ?? 'home'), updateBar(current), h('div', { className: 'content' }, ...view(state ?? {}).flat().filter(Boolean)));
  window.scrollTo(0, 0);
}

api.onState(render);
api.onUpdate(onUpdate);
api.action('ready').then(render);
