// Keeps threat data fresh: downloads rules.json from the Anti-Linkem repository
// and the OpenPhish feed every few hours, caching them in the data folder so the
// app works offline. Only GitHub is contacted; no listed link is ever opened.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FEED_SOURCES, buildThreatData, parseUrlFeed } from '../src/checks/feeds.js';
import { readJson, writeJson } from './store.js';
import { timeoutSignal } from '../src/timeout.js';

const REFRESH_MS = 6 * 60 * 60 * 1000;

let current = null;
let lastUpdated = null;

function bundledRules(appPath) {
  try {
    return JSON.parse(readFileSync(join(appPath, 'data', 'rules.json'), 'utf8'));
  } catch {
    return { patterns: [], domains: [] };
  }
}

function rebuild(rules, openphishList) {
  current = buildThreatData({ rules, feeds: { openphish: new Set(openphishList) } });
}

async function download(url) {
  const response = await fetch(url, { signal: timeoutSignal(15_000) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

/** Load cached data straight away, then refresh in the background. */
export function startFeeds(appPath, { extraDomains = () => [] } = {}) {
  const cache = readJson('feeds.json', null);
  const rules = cache?.rules ?? bundledRules(appPath);
  rebuild(withExtra(rules, extraDomains()), cache?.openphish ?? []);
  lastUpdated = cache?.updatedAt ?? null;

  const refresh = async () => {
    try {
      const [rulesText, openphishText] = await Promise.all([download(FEED_SOURCES.rules), download(FEED_SOURCES.openphish)]);
      const freshRules = JSON.parse(rulesText);
      const openphish = [...parseUrlFeed(openphishText)];
      lastUpdated = Date.now();
      writeJson('feeds.json', { rules: freshRules, openphish, updatedAt: lastUpdated });
      rebuild(withExtra(freshRules, extraDomains()), openphish);
    } catch {
      // offline or GitHub unreachable: keep using the cached copy
    }
  };
  refresh();
  setInterval(refresh, REFRESH_MS).unref?.();

  return {
    get threatData() {
      return current;
    },
    get lastUpdated() {
      return lastUpdated;
    },
    /** Re-apply after the user blocks a site. */
    reloadExtras() {
      const cached = readJson('feeds.json', null);
      rebuild(withExtra(cached?.rules ?? bundledRules(appPath), extraDomains()), cached?.openphish ?? []);
    },
  };
}

/** Sites the user blocked themselves are added as blocklist domains. */
function withExtra(rules, domains) {
  return { ...rules, domains: [...(rules.domains ?? []), ...domains.map((domain) => ({ domain, severity: 'danger', reason: 'You blocked this site.' }))] };
}
