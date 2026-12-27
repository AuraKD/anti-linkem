// Runs in every page. Catches a click on a link to another site before the
// browser acts on it, asks the Anti-Linkem app about it, and only then opens it.
(() => {
  const { linkToCheck } = globalThis.AntiLinkemLinks;
  if (!(document.documentElement instanceof HTMLElement)) return;

  let enabled = true;
  chrome.storage.local.get({ enabled: true }).then((stored) => (enabled = stored.enabled));
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.enabled) enabled = changes.enabled.newValue !== false;
  });

  const pending = new Set(); // links being checked now, so a double click asks once

  // Capture phase on window: this runs before the page's own click handlers.
  window.addEventListener('click', onClick, true);
  window.addEventListener('auxclick', onClick, true);

  function onClick(event) {
    if (!enabled || event.defaultPrevented) return;
    if (event.type === 'click' ? event.button !== 0 : event.button !== 1) return;
    // After the extension is updated or removed, old copies of this script can no
    // longer reach it. Leave the link alone rather than break it.
    if (!chrome.runtime?.id) return;

    const anchor = event.composedPath().find((el) => el instanceof Element && /^(a|area)$/i.test(el.localName) && el.href);
    if (!anchor) return;
    const href = typeof anchor.href === 'string' ? anchor.href : new URL(anchor.href.baseVal, document.baseURI).href; // links inside SVG pictures
    const link = linkToCheck(href, pageAddress());
    if (!link) return;

    event.preventDefault();
    event.stopImmediatePropagation();
    if (pending.has(link)) return;
    check(link, howToOpen(event, anchor));
  }

  // Blank frames have no address of their own; use the page they belong to.
  function pageAddress() {
    return location.protocol.startsWith('http') ? location.href : document.referrer || document.baseURI;
  }

  // Keep what the click would have done: this tab, a new tab, or a background tab.
  function howToOpen(event, anchor) {
    if (event.button === 1 || event.ctrlKey || event.metaKey) return event.shiftKey ? 'new-tab' : 'background-tab';
    if (event.shiftKey) return 'new-tab';
    const target = (anchor.getAttribute('target') || document.querySelector('base[target]')?.target || '_self').toLowerCase();
    if (target === '_self' || (target === '_parent' && window.parent === window.top)) return target === '_self' ? 'here' : 'whole-tab';
    return target === '_top' || target === '_parent' ? 'whole-tab' : 'new-tab';
  }

  async function check(link, how) {
    pending.add(link);
    const toast = createToast(new URL(link).hostname);
    const slow = setTimeout(() => toast.show('Checking this link…'), 200); // most checks are quicker than this
    try {
      let answer = await chrome.runtime.sendMessage({ type: 'check', link });
      while (answer?.status === 'waiting') {
        if (answer.stage !== 'checking') {
          clearTimeout(slow);
          if (answer.stage === 'block') toast.show('Dangerous link stopped. See why in Anti-Linkem.', { tone: 'red' });
          else toast.show('Anti-Linkem needs your answer. Look for its window.', { tone: 'amber' });
        }
        answer = await chrome.runtime.sendMessage({ type: 'wait', id: answer.id, stage: answer.stage, how });
      }
      clearTimeout(slow);
      if (answer?.status === 'open') {
        toast.remove();
        if (how === 'here') location.assign(answer.url);
      } else if (answer?.status === 'closed') {
        toast.show('Link not opened.', { closeAfter: 2500 });
      } else {
        askWithoutApp(toast, link, how);
      }
    } catch {
      clearTimeout(slow);
      askWithoutApp(toast, link, how);
    } finally {
      pending.delete(link);
    }
  }

  // The app didn't answer, so nothing has been checked. Never open the link silently.
  function askWithoutApp(toast, link, how) {
    toast.show('This link wasn’t checked, because Anti-Linkem isn’t running. Start it, then try again.', {
      tone: 'amber',
      buttons: [
        ['Try again', () => (toast.remove(), check(link, how))],
        ['Open anyway', () => {
          toast.remove();
          if (how === 'here') location.assign(link);
          else chrome.runtime.sendMessage({ type: 'open', link, how });
        }],
        ['Cancel', () => toast.remove()],
      ],
    });
  }

  // ---------- the small message in the corner of the page ----------

  const STYLE = `
    .box { position: fixed; right: 16px; bottom: 16px; z-index: 2147483647; box-sizing: border-box; width: 320px; max-width: calc(100vw - 32px);
      padding: 14px 16px; background: #000; color: #fff; border: 1px solid #3a3a3a; border-left: 4px solid #fff; border-radius: 10px;
      font: 14px/1.4 'Segoe UI', system-ui, sans-serif; text-align: left; box-shadow: 0 8px 30px rgba(0, 0, 0, .5); }
    .red { border-left-color: #ff4545; } .amber { border-left-color: #ffb020; }
    .site { color: #a0a0a0; font-size: 12px; margin-top: 4px; overflow-wrap: anywhere; }
    .buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    button { font: inherit; font-size: 13px; padding: 6px 12px; color: #fff; background: #000; border: 1px solid #3a3a3a; border-radius: 8px; cursor: pointer; }
    button:hover { border-color: #fff; } button:first-child { background: #fff; color: #000; border-color: #fff; font-weight: 600; }`;

  function createToast(site) {
    const host = document.createElement('div');
    const root = host.attachShadow({ mode: 'closed' });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(STYLE);
    root.adoptedStyleSheets = [sheet];
    let timer;
    const remove = () => (clearTimeout(timer), host.remove());
    const line = (className, text) => Object.assign(document.createElement('div'), { className, textContent: text });

    function show(text, { tone = '', buttons = [], closeAfter } = {}) {
      clearTimeout(timer);
      const box = line(`box ${tone}`, '');
      box.setAttribute('role', 'status');
      box.append(line('', text), line('site', site));
      if (buttons.length) {
        const row = line('buttons', '');
        for (const [label, action] of buttons) {
          const button = document.createElement('button');
          button.textContent = label;
          button.addEventListener('click', (event) => event.isTrusted && action()); // a real click, not the page's script
          row.append(button);
        }
        box.append(row);
      }
      root.replaceChildren(box);
      document.documentElement.append(host);
      if (closeAfter) timer = setTimeout(remove, closeAfter);
    }
    return { show, remove };
  }
})();
