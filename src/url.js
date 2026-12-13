import { MULTI_PART_SUFFIXES } from './data/lists.js';

/**
 * Parse a link the way a user would paste it. Adds "https://" when the scheme
 * is missing ("grabify.link/abc"). Returns null when it can't be read as a URL.
 */
export function parseLink(input) {
  const text = String(input ?? '').trim();
  if (!text) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(text);
  // "example.com:8080/x" looks like a scheme but isn't; treat host:port as missing scheme.
  const looksLikeHostPort = /^[^/:]+:\d+(\/|$)/.test(text);
  const candidate = hasScheme && !looksLikeHostPort ? text : `https://${text}`;
  try {
    return new URL(candidate);
  } catch {
    return null;
  }
}

/** Hostname in lowercase, without a trailing dot or leading "www.". */
export function cleanHost(url) {
  return url.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
}

/** True when the host is a raw IPv4 or IPv6 address instead of a name. */
export function isIpAddress(host) {
  if (host.startsWith('[') && host.endsWith(']')) return true; // IPv6
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

/**
 * The part of a hostname someone actually registers, e.g.
 * "steamcommunity.com.trade-offer.ru" -> "trade-offer.ru".
 * A simplified version of the Public Suffix List, good enough for these checks.
 */
export function registrableDomain(host) {
  if (isIpAddress(host)) return host;
  const labels = host.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  const take = MULTI_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.slice(-take).join('.');
}

/** True when host is the domain itself or any subdomain of it. */
export function hostMatches(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

/** Find which entry of a domain set the host belongs to, if any. */
export function findInSet(host, set) {
  for (const domain of set) {
    if (hostMatches(host, domain)) return domain;
  }
  return null;
}
