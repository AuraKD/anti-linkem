// "Test my key" for the Settings screen. Each test makes one harmless lookup
// for example.com and explains common mistakes in plain words.

import { timeoutSignal } from '../timeout.js';
const SB_TEST = 'https://safebrowsing.googleapis.com/v5/urls:search';

async function readError(response) {
  try {
    const body = await response.json();
    const reasons = (body?.error?.details ?? []).map((d) => d.reason).filter(Boolean);
    return { message: body?.error?.message ?? '', reasons, status: body?.error?.status ?? '' };
  } catch {
    return { message: '', reasons: [], status: '' };
  }
}

/** @returns {Promise<{ ok: boolean, message: string }>} */
export async function testSafeBrowsingKey(key, { fetchImpl = fetch } = {}) {
  if (!key) return { ok: false, message: 'Paste a key first.' };
  if (!/^AIza[0-9A-Za-z_-]{30,}$/.test(key.trim())) {
    return { ok: false, message: 'That doesn’t look like a Google API key. Google keys start with "AIza" and are about 39 characters long.' };
  }
  let response;
  try {
    const params = new URLSearchParams({ urls: 'https://example.com/', key: key.trim() });
    response = await fetchImpl(`${SB_TEST}?${params}`, { signal: timeoutSignal(8000) });
  } catch {
    return { ok: false, message: 'Couldn’t reach Google. Check your internet connection and try again.' };
  }
  if (response.ok) return { ok: true, message: 'It works! Google Safe Browsing is on.' };

  const error = await readError(response);
  const text = `${error.message} ${error.reasons.join(' ')}`;
  if (/SERVICE_DISABLED|has not been used|is disabled/i.test(text)) {
    return { ok: false, message: 'The key is real, but the Safe Browsing API isn’t turned on yet. In Google Cloud, go to APIs & Services → Library, search for "Safe Browsing API" and click Enable. It can take a few minutes to start working.' };
  }
  if (/API_KEY_SERVICE_BLOCKED|blocked/i.test(text)) {
    return { ok: false, message: 'The key is restricted to a different API. In Google Cloud, open the key under Credentials, and under "API restrictions" make sure "Safe Browsing API" is ticked.' };
  }
  if (/API_KEY_INVALID|not valid|expired/i.test(text) || response.status === 400) {
    return { ok: false, message: 'Google says this key isn’t valid. It may have been deleted or mistyped. Copy it again from Google Cloud → APIs & Services → Credentials.' };
  }
  if (response.status === 429) return { ok: false, message: 'The key works but has hit Google’s limit for now. Try again later.' };
  return { ok: false, message: `Google returned an error (HTTP ${response.status}). ${error.message}`.trim() };
}

/** @returns {Promise<{ ok: boolean, message: string }>} */
export async function testVirusTotalKey(key, { fetchImpl = fetch } = {}) {
  if (!key) return { ok: false, message: 'Paste a key first.' };
  if (!/^[0-9a-f]{64}$/i.test(key.trim())) {
    return { ok: false, message: 'That doesn’t look like a VirusTotal key. VirusTotal keys are 64 letters and numbers (0-9, a-f).' };
  }
  let response;
  try {
    response = await fetchImpl('https://www.virustotal.com/api/v3/domains/example.com', { headers: { 'x-apikey': key.trim() }, signal: timeoutSignal(8000) });
  } catch {
    return { ok: false, message: 'Couldn’t reach VirusTotal. Check your internet connection and try again.' };
  }
  if (response.ok) return { ok: true, message: 'It works! VirusTotal reports and scans are on.' };
  if (response.status === 401 || response.status === 403) return { ok: false, message: 'VirusTotal says this key isn’t valid. Copy it again from your VirusTotal profile → API key.' };
  if (response.status === 429) return { ok: false, message: 'The key works, but it’s over the free limit right now (4 lookups a minute, 500 a day). Wait a minute and try again.' };
  return { ok: false, message: `VirusTotal returned an error (HTTP ${response.status}).` };
}
