// Local history of checked links, kept only on the user's PC.
// Pure functions on a plain object so they're easy to test; main.js saves it to disk.

export const RECURRING = {
  times: 3, // the same link this many times...
  withinMs: 7 * 24 * 60 * 60 * 1000, // ...within 7 days counts as recurring
};
const MAX_LINKS = 2000;
const MAX_TIMES = 20;

export function emptyHistory() {
  return { links: {}, sites: {} };
}

/** A stable key for a link: lowercase host, no fragment, no trailing slash. */
export function linkKey(link) {
  try {
    const url = new URL(link);
    url.hash = '';
    url.hostname = url.hostname.toLowerCase();
    return url.href.replace(/\/$/, '');
  } catch {
    return String(link);
  }
}

/**
 * Record one check. Returns the updated entry for the link.
 * @param {{links: object, sites: object}} history mutated in place
 */
export function recordCheck(history, { link, host, verdict }, now = Date.now()) {
  const key = linkKey(link);
  const entry = history.links[key] ?? { url: key, host, count: 0, firstSeen: now, times: [] };
  entry.count += 1;
  entry.lastSeen = now;
  entry.lastVerdict = verdict;
  entry.times = [...entry.times, now].slice(-MAX_TIMES);
  history.links[key] = entry;

  const site = history.sites[host] ?? { count: 0, links: 0, firstSeen: now };
  site.count += 1;
  if (entry.count === 1) site.links += 1;
  site.lastSeen = now;
  history.sites[host] = site;

  prune(history);
  return { ...entry, recurring: isRecurring(entry, now), siteCount: site.count };
}

/** Look up a link without recording it. */
export function lookup(history, link, now = Date.now()) {
  const entry = history.links[linkKey(link)];
  return entry ? { ...entry, recurring: isRecurring(entry, now) } : null;
}

export function isRecurring(entry, now = Date.now()) {
  const recent = (entry?.times ?? []).filter((time) => now - time <= RECURRING.withinMs);
  return recent.length >= RECURRING.times;
}

/** Newest first, for the History screen. */
export function listHistory(history, { query = '', limit = 200 } = {}, now = Date.now()) {
  const needle = query.trim().toLowerCase();
  return Object.values(history.links)
    .filter((entry) => !needle || entry.url.toLowerCase().includes(needle))
    .sort((a, b) => b.lastSeen - a.lastSeen)
    .slice(0, limit)
    .map((entry) => ({ ...entry, recurring: isRecurring(entry, now) }));
}

export function removeLink(history, link) {
  delete history.links[linkKey(link)];
}

function prune(history) {
  const keys = Object.keys(history.links);
  if (keys.length <= MAX_LINKS) return;
  keys
    .sort((a, b) => history.links[a].lastSeen - history.links[b].lastSeen)
    .slice(0, keys.length - MAX_LINKS)
    .forEach((key) => delete history.links[key]);
}
