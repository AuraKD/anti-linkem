// VirusTotal API v3. Reading reports never visits the link. Only submitScan()
// makes VirusTotal's own servers visit it, and only when the user asks.
// Docs: https://docs.virustotal.com/reference/overview
// Free key limits: 4 requests a minute, 500 a day, not for commercial products.

import { timeoutSignal } from '../timeout.js';
const API = 'https://www.virustotal.com/api/v3';

/** VirusTotal's id for a URL: base64url of the URL without "=" padding. */
export function urlId(url) {
  return Buffer.from(url).toString('base64url');
}

async function call(path, apiKey, { method = 'GET', body, fetchImpl = fetch, timeoutMs = 5000 } = {}) {
  const response = await fetchImpl(`${API}${path}`, {
    method,
    headers: { 'x-apikey': apiKey, accept: 'application/json', ...(body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) },
    body,
    signal: timeoutSignal(timeoutMs),
  });
  if (response.status === 404) return null; // VirusTotal has never seen it
  if (response.status === 429) throw Object.assign(new Error('VirusTotal limit reached, try again in a minute'), { code: 'rate-limited' });
  if (response.status === 401 || response.status === 403) throw Object.assign(new Error('VirusTotal rejected the API key'), { code: 'bad-key' });
  if (!response.ok) throw Object.assign(new Error(`VirusTotal error (HTTP ${response.status})`), { code: 'http' });
  return response.json();
}

/** Turn last_analysis_stats into one of: dangerous, suspicious, clean. */
export function judgeStats(stats = {}) {
  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  if (malicious >= 2) return 'dangerous';
  if (malicious === 1 || suspicious >= 2) return 'suspicious';
  return 'clean';
}

function summarize(kind, stats) {
  const engines = Object.values(stats).reduce((sum, n) => sum + (Number(n) || 0), 0);
  return { kind, judgement: judgeStats(stats), malicious: stats.malicious ?? 0, suspicious: stats.suspicious ?? 0, engines };
}

/**
 * Look up what VirusTotal already knows about a link and its site. Never visits the link.
 * @returns {Promise<{ known: boolean, url: object|null, domain: object|null }>}
 */
export async function lookupReports(link, apiKey, options = {}) {
  const host = new URL(link).hostname.replace(/^www\./, '');
  const [urlReport, domainReport] = await Promise.all([
    call(`/urls/${urlId(link)}`, apiKey, options),
    call(`/domains/${encodeURIComponent(host)}`, apiKey, options),
  ]);
  const urlStats = urlReport?.data?.attributes?.last_analysis_stats;
  const domainStats = domainReport?.data?.attributes?.last_analysis_stats;
  const url = urlStats ? summarize('link', urlStats) : null;
  // A domain VirusTotal has only heard of, with no engine results, doesn't count as known.
  const domain = domainStats && Object.values(domainStats).some((n) => n > 0) ? summarize('site', domainStats) : null;
  return { known: Boolean(url || domain), url, domain };
}

/** Findings for the verdict screen from a lookupReports() result. */
export function reportFindings(reports) {
  const findings = [];
  for (const report of [reports.url, reports.domain]) {
    if (!report) continue;
    const what = report.kind === 'link' ? 'this link' : 'this site';
    if (report.judgement === 'dangerous') {
      findings.push({ id: `vt-${report.kind}`, severity: 'danger', message: `${report.malicious} of ${report.engines} VirusTotal security engines flag ${what} as malicious.` });
    } else if (report.judgement === 'suspicious') {
      findings.push({ id: `vt-${report.kind}`, severity: 'warn', message: `Some VirusTotal engines flag ${what} (${report.malicious} malicious, ${report.suspicious} suspicious out of ${report.engines}).` });
    } else {
      findings.push({ id: `vt-${report.kind}`, severity: 'info', message: `VirusTotal has checked ${what} before: no engines flagged it.` });
    }
  }
  return findings;
}

/**
 * Ask VirusTotal to scan a link it hasn't seen. VirusTotal's servers visit it,
 * never the user's PC. The link becomes visible to other VirusTotal users.
 * @returns {Promise<string>} analysis id
 */
export async function submitScan(link, apiKey, options = {}) {
  const result = await call('/urls', apiKey, { ...options, method: 'POST', body: new URLSearchParams({ url: link }).toString() });
  const id = result?.data?.id;
  if (!id) throw Object.assign(new Error('VirusTotal did not accept the link'), { code: 'http' });
  return id;
}

/**
 * Wait for a scan to finish. Checks every few seconds, up to maxWaitMs.
 * @returns {Promise<{ done: boolean, report: object|null }>}
 */
export async function waitForScan(analysisId, apiKey, { intervalMs = 15_000, maxWaitMs = 120_000, onProgress, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), ...options } = {}) {
  const started = Date.now();
  while (Date.now() - started <= maxWaitMs) {
    const result = await call(`/analyses/${encodeURIComponent(analysisId)}`, apiKey, options);
    const attributes = result?.data?.attributes;
    onProgress?.(attributes?.status ?? 'queued');
    if (attributes?.status === 'completed') return { done: true, report: summarize('link', attributes.stats ?? {}) };
    await sleep(intervalMs);
  }
  return { done: false, report: null };
}
