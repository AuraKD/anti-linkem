// Google Safe Browsing v5 lookup.
// Docs: https://developers.google.com/safe-browsing/reference/rest/v5/urls/search
// Free for non-commercial use: https://developers.google.com/safe-browsing/reference/Appropriate.Usage

import { timeoutSignal } from '../timeout.js';
const ENDPOINT = 'https://safebrowsing.googleapis.com/v5/urls:search';

const THREAT_NAMES = {
  MALWARE: 'malware',
  SOCIAL_ENGINEERING: 'phishing or a scam',
  UNWANTED_SOFTWARE: 'unwanted software',
  POTENTIALLY_HARMFUL_APPLICATION: 'a harmful app',
};

/**
 * Ask Google whether a link is on its list of dangerous sites.
 * Only the link is sent to Google; the site itself is never visited.
 * @param {string} link
 * @param {{ apiKey?: string, fetchImpl?: typeof fetch, timeoutMs?: number }} options
 */
export async function checkSafeBrowsing(link, { apiKey = process.env.GOOGLE_SAFE_BROWSING_KEY, fetchImpl = fetch, timeoutMs = 4000 } = {}) {
  if (!apiKey) {
    return [{ id: 'safe-browsing-skipped', severity: 'info', message: 'Google Safe Browsing was skipped because no API key is set (see README).' }];
  }

  const params = new URLSearchParams();
  params.append('urls', link);
  params.append('key', apiKey);

  let response;
  try {
    response = await fetchImpl(`${ENDPOINT}?${params}`, { signal: timeoutSignal(timeoutMs) });
  } catch (error) {
    return [{ id: 'safe-browsing-error', severity: 'info', message: `Couldn't reach Google Safe Browsing (${error.name === 'TimeoutError' ? 'timed out' : 'network error'}).` }];
  }

  if (!response.ok) {
    return [{ id: 'safe-browsing-error', severity: 'info', message: `Google Safe Browsing returned an error (HTTP ${response.status}). Check your API key.` }];
  }

  let body;
  try {
    body = await response.json();
  } catch {
    return [{ id: 'safe-browsing-error', severity: 'info', message: 'Google Safe Browsing sent an unreadable answer.' }];
  }
  const types = new Set((body.threats ?? []).flatMap((threat) => threat.threatTypes ?? []));
  if (types.size === 0) return [];

  const names = [...types].map((type) => THREAT_NAMES[type] ?? type.toLowerCase().replace(/_/g, ' '));
  return [{ id: 'safe-browsing', severity: 'danger', message: `Google lists this site as ${names.join(' and ')}.` }];
}
