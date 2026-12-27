// Which links need checking, and where a link really goes. No browser APIs here,
// so the tests can load this file too. Shared with content.js through globalThis.
globalThis.AntiLinkemLinks = (() => {
  // Sites that wrap outside links in their own address, like the links under a
  // YouTube video. The real destination is in the address, so it can be read
  // without opening anything.
  const WRAPPERS = [
    { host: /(^|\.)youtube\.com$/, path: /^\/redirect$/, params: ['q'] },
    { host: /(^|\.)google\.[a-z.]{2,6}$/, path: /^\/url$/, params: ['q', 'url'] },
    { host: /^(l|lm)\.(facebook|instagram|messenger)\.com$/, path: /^\//, params: ['u'] },
    { host: /^(steamcommunity\.com|store\.steampowered\.com)$/, path: /^\/linkfilter\/?$/, params: ['u', 'url'] },
    { host: /^out\.reddit\.com$/, path: /^\//, params: ['url'] },
    { host: /(^|\.)duckduckgo\.com$/, path: /^\/l\/?$/, params: ['uddg'] },
    { host: /^(www\.)?vk\.com$/, path: /^\/away\.php$/, params: ['to'] },
    { host: /(^|\.)bing\.com$/, path: /^\/ck\/a$/, params: ['u'], decode: fromBing },
  ];

  // Anyone can put a page on these, so another address on the same service is
  // still someone else's site.
  const SHARED_HOSTS = new Set([
    'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'web.app', 'firebaseapp.com',
    'herokuapp.com', 'onrender.com', 'glitch.me', 'repl.co', 'replit.app', 'blogspot.com', 'wordpress.com', 'weebly.com',
    'wixsite.com', 'carrd.co', 'itch.io', 'neocities.org', 'ngrok.io', 'ngrok-free.app',
  ]);
  const SHARED_PAGES = new Set(['sites.google.com', 'docs.google.com', 'drive.google.com', 'script.google.com']);

  // Bing writes the destination as "a1" followed by base64.
  function fromBing(value) {
    if (!value.startsWith('a1')) return null;
    const bytes = Uint8Array.from(atob(value.slice(2).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  }

  function webUrl(text) {
    try {
      const url = new URL(text);
      return url.protocol === 'http:' || url.protocol === 'https:' ? url : null;
    } catch {
      return null;
    }
  }

  function unwrapOnce(url) {
    const host = url.hostname.toLowerCase();
    for (const wrapper of WRAPPERS) {
      if (!wrapper.host.test(host) || !wrapper.path.test(url.pathname)) continue;
      for (const param of wrapper.params) {
        const value = url.searchParams.get(param);
        if (!value) continue;
        try {
          const inner = webUrl(wrapper.decode ? wrapper.decode(value) : value);
          if (inner) return inner;
        } catch {
          // not in the form we know; check the wrapped link as it is
        }
      }
    }
    return null;
  }

  /** The real destination of a wrapped link. Wrappers can be nested, so look a few levels deep. */
  function unwrap(url) {
    let result = url;
    for (let i = 0; i < 4; i += 1) {
      const inner = unwrapOnce(result);
      if (!inner) break;
      result = inner;
    }
    return result;
  }

  const plainHost = (url) => url.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');

  /** The part of a hostname someone registers: "old.reddit.com" -> "reddit.com". */
  function siteOf(host) {
    if (host.startsWith('[') || /^\d+(\.\d+){3}$/.test(host)) return host;
    const labels = host.split('.');
    const take = /^(com?|net|org|gov|edu|ac)\.[a-z]{2}$/.test(labels.slice(-2).join('.')) ? 3 : 2;
    return labels.slice(-take).join('.');
  }

  function sameSite(a, b) {
    const hostA = plainHost(a);
    const hostB = plainHost(b);
    if (hostA === hostB) return true;
    if (SHARED_PAGES.has(hostB)) return false;
    const site = siteOf(hostB);
    return site === siteOf(hostA) && !SHARED_HOSTS.has(site);
  }

  /**
   * The address to check for a clicked link, or null when it can open as normal:
   * links within the site you're already on, and anything that isn't a web link.
   */
  function linkToCheck(href, pageHref) {
    const url = webUrl(href);
    if (!url) return null;
    const target = unwrap(url);
    const page = webUrl(pageHref);
    return page && sameSite(page, target) ? null : target.href;
  }

  return { linkToCheck, unwrap };
})();
