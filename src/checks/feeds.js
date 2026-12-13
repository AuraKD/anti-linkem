// Threat data that updates without an app update: downloaded feeds of known
// bad links, and a rules file (data/rules.json in the repository) describing
// kinds of scams. Downloading these never opens any of the listed links.

import { isOfficialGamingHost } from './lookalike.js';

export const FEED_SOURCES = {
  rules: 'https://raw.githubusercontent.com/AuraKD/anti-linkem/main/data/rules.json',
  // OpenPhish community feed: free for non-commercial use, updated every 12 hours.
  // https://github.com/openphish/public_feed
  openphish: 'https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt',
};

const MAX_REGEX_LENGTH = 300;

/** Make URLs comparable: lowercase host, no fragment, no trailing slash. */
export function normalizeUrl(link) {
  try {
    const url = new URL(link);
    url.hash = '';
    url.hostname = url.hostname.toLowerCase();
    return url.href.replace(/\/$/, '');
  } catch {
    return null;
  }
}

/** A feed of one URL per line (OpenPhish style). */
export function parseUrlFeed(text) {
  const urls = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const normalized = normalizeUrl(trimmed);
    if (normalized) urls.add(normalized);
  }
  return urls;
}

/** Validate and compile data/rules.json. Bad entries are skipped, never fatal. */
export function compileRules(rules) {
  const domains = new Map();
  const patterns = [];
  for (const entry of rules?.domains ?? []) {
    if (typeof entry?.domain !== 'string') continue;
    domains.set(entry.domain.toLowerCase().replace(/^www\./, ''), {
      severity: entry.severity === 'warn' ? 'warn' : 'danger',
      reason: String(entry.reason ?? 'Reported as malicious.'),
    });
  }
  for (const entry of rules?.patterns ?? []) {
    if (typeof entry?.regex !== 'string' || entry.regex.length > MAX_REGEX_LENGTH) continue;
    try {
      patterns.push({
        id: String(entry.id ?? 'rule'),
        target: entry.target === 'url' ? 'url' : 'host',
        re: new RegExp(entry.regex, 'i'),
        severity: ['danger', 'warn', 'info'].includes(entry.severity) ? entry.severity : 'warn',
        message: String(entry.message ?? 'Matches a known scam pattern.'),
      });
    } catch {
      // skip invalid regex
    }
  }
  return { domains, patterns, version: rules?.version ?? null, updated: rules?.updated ?? null };
}

/** Combine compiled rules and feeds into what checkLink() expects. */
export function buildThreatData({ rules, feeds = {} } = {}) {
  const compiled = compileRules(rules);
  return { ...compiled, feeds };
}

/**
 * @param {URL} url
 * @param {string} host
 * @param {{ domains: Map, patterns: Array, feeds: Record<string, Set<string>> }} threatData
 */
export function checkThreatData(url, host, threatData) {
  if (!threatData) return [];
  const findings = [];

  for (const [domain, info] of threatData.domains ?? []) {
    if (host === domain || host.endsWith(`.${domain}`)) {
      findings.push({ id: 'rules-domain', severity: info.severity, message: `${domain} is on the Anti-Linkem blocklist: ${info.reason}` });
      break;
    }
  }

  const normalized = normalizeUrl(url.href);
  for (const [name, urls] of Object.entries(threatData.feeds ?? {})) {
    if (normalized && urls?.has(normalized)) {
      findings.push({ id: `feed-${name}`, severity: 'danger', message: `This exact link is on the ${name === 'openphish' ? 'OpenPhish' : name} list of active phishing pages.` });
    }
  }

  if (!isOfficialGamingHost(host)) {
    for (const pattern of threatData.patterns ?? []) {
      const subject = pattern.target === 'url' ? url.href : host;
      if (pattern.re.test(subject)) findings.push({ id: `rule-${pattern.id}`, severity: pattern.severity, message: pattern.message });
    }
  }

  return findings;
}
