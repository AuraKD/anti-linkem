// The sandbox: opens a link in a throwaway Chromium on the server, follows every
// redirect, and takes a screenshot. Each scan gets a brand-new browser context
// (no cookies, no storage) that is destroyed afterwards. Downloads are refused.
//
// Run this ONLY on the cloud server. Running it on your own PC would visit the
// link from your IP address, which is exactly what Anti-Linkem exists to avoid.

import { chromium } from 'playwright';
import { isPublicHost } from './networkGuard.js';

const DEFAULTS = {
  navigationTimeoutMs: 15_000, // first page load
  settleMs: 2_500, // quiet time to wait for script or meta-refresh redirects
  totalTimeoutMs: 25_000, // hard cap for the whole scan
  maxHops: 15,
  maxRequests: 400,
};

let sharedBrowser = null;

/** Start (or reuse) the headless browser. One browser, a fresh context per scan. */
export async function getBrowser() {
  if (sharedBrowser?.isConnected()) return sharedBrowser;
  sharedBrowser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_PATH || undefined,
    // Chromium's own sandbox is an extra wall around malicious pages. Keep it on
    // in production; CHROMIUM_SANDBOX=off is only for environments that can't run it.
    chromiumSandbox: process.env.CHROMIUM_SANDBOX !== 'off',
  });
  return sharedBrowser;
}

export async function closeBrowser() {
  await sharedBrowser?.close().catch(() => {});
  sharedBrowser = null;
}

/**
 * Visit a link in the sandbox.
 * @param {string} link an http(s) URL
 * @param {{ allowPrivate?: boolean, screenshot?: boolean } & Partial<typeof DEFAULTS>} options
 *   allowPrivate is for tests only: it lets the sandbox open 127.0.0.1.
 */
export async function scanInSandbox(link, options = {}) {
  const settings = { ...DEFAULTS, ...options };
  const started = Date.now();
  const browser = await getBrowser();
  const context = await browser.newContext({
    acceptDownloads: false,
    serviceWorkers: 'block',
    viewport: { width: 1280, height: 800 },
    locale: 'en-US',
  });

  const hops = [];
  const statusByUrl = new Map();
  const blocked = [];
  const downloads = [];
  let requestCount = 0;
  let lastNavigationAt = Date.now();
  const hostCache = new Map();

  const hostAllowed = async (hostname) => {
    if (settings.allowPrivate) return true;
    if (!hostCache.has(hostname)) hostCache.set(hostname, isPublicHost(hostname));
    return hostCache.get(hostname);
  };

  try {
    // Every request the page makes passes through here first.
    await context.route('**/*', async (route) => {
      const url = new URL(route.request().url());
      requestCount += 1;
      if (requestCount > settings.maxRequests) return route.abort('blockedbyclient');
      if (!['http:', 'https:'].includes(url.protocol)) return route.continue();
      if (!(await hostAllowed(url.hostname))) {
        blocked.push(url.hostname);
        return route.abort('blockedbyclient');
      }
      return route.continue();
    });

    const page = await context.newPage();

    page.on('request', (request) => {
      if (!request.isNavigationRequest() || request.frame() !== page.mainFrame()) return;
      const url = request.url();
      if (hops.at(-1)?.url === url) return;
      const how = hops.length === 0 ? 'start' : request.redirectedFrom() ? 'server redirect' : 'page redirect';
      if (hops.length < settings.maxHops) hops.push({ url, how });
      lastNavigationAt = Date.now();
    });
    page.on('response', (response) => {
      if (response.request().isNavigationRequest()) statusByUrl.set(response.url(), response.status());
    });
    page.on('download', (download) => {
      downloads.push({ url: download.url(), filename: download.suggestedFilename() });
    });

    let loadError = null;
    try {
      await page.goto(link, { waitUntil: 'load', timeout: settings.navigationTimeoutMs });
    } catch (error) {
      // "Download is starting" is expected when the link is a file; anything else is a real failure.
      if (!/download is starting/i.test(error.message)) loadError = error.message.split('\n')[0];
    }

    // Wait for meta-refresh and script redirects until the page has been quiet for settleMs.
    while (Date.now() - started < settings.totalTimeoutMs && hops.length < settings.maxHops) {
      const quietFor = Date.now() - lastNavigationAt;
      if (quietFor >= settings.settleMs) break;
      await page.waitForTimeout(Math.min(500, settings.settleMs - quietFor));
    }
    await page.waitForLoadState('load', { timeout: 3_000 }).catch(() => {});

    const finalUrl = page.url();
    const signals = await page
      .evaluate(() => ({
        title: document.title.slice(0, 200),
        hasPasswordField: Boolean(document.querySelector('input[type="password"]')),
        formTargets: [...document.forms].map((form) => form.action).filter(Boolean).slice(0, 10),
      }))
      .catch(() => ({ title: '', hasPasswordField: false, formTargets: [] }));

    let screenshot = null;
    if (settings.screenshot !== false && !finalUrl.startsWith('chrome-error:')) {
      const image = await page.screenshot({ type: 'jpeg', quality: 60, timeout: 5_000 }).catch(() => null);
      screenshot = image ? image.toString('base64') : null;
    }

    return {
      finalUrl,
      chain: hops.map((hop) => ({ ...hop, status: statusByUrl.get(hop.url) ?? null })),
      page: signals,
      downloads,
      blockedHosts: [...new Set(blocked)],
      loadError,
      screenshot,
      durationMs: Date.now() - started,
    };
  } finally {
    await context.close().catch(() => {});
  }
}
