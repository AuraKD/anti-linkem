// Full check = the quick address checks plus a sandbox visit, combined into one verdict.
import { checkLink, verdictFor } from '../src/index.js';
import { checkSafeBrowsing } from '../src/checks/safeBrowsing.js';
import { parseLink, cleanHost, registrableDomain } from '../src/url.js';
import { RISKY_EXTENSIONS } from '../src/data/lists.js';
import { scanInSandbox } from './sandbox.js';
import { isPublicHost } from './networkGuard.js';

// Links that may be used up or change an account if a server opens them.
const ONE_TIME_LINK = /(reset|recover|verify|verification|confirm|magic|one[-_]?time|otp|unsubscribe|activate|oauth|authorize|token=|code=|sig=)/i;

export function looksLikeOneTimeLink(url) {
  return ONE_TIME_LINK.test(url.pathname + url.search);
}

/**
 * @param {string} input
 * @param {{ allowPrivate?: boolean, apiKey?: string, fetchImpl?: typeof fetch, safeBrowsing?: boolean, sandbox?: object }} options
 */
export async function fullCheck(input, options = {}) {
  const quick = await checkLink(input, options);
  const result = { ...quick, finalUrl: null, chain: [], page: null, screenshot: null, sandbox: 'skipped' };
  const url = quick.url ? parseLink(quick.url) : null;

  // No need to visit something we already know is bad, or something that isn't a web link.
  if (!url || quick.verdict === 'dangerous' || !['http:', 'https:'].includes(url.protocol)) return result;

  if (looksLikeOneTimeLink(url)) {
    result.findings.push({ id: 'one-time-link', severity: 'info', message: "Not opened in the sandbox because it looks like a private one-time link (password reset, sign-in or invite). Only the address was checked." });
    return result;
  }

  if (!options.allowPrivate && !(await isPublicHost(url.hostname))) {
    result.findings.push({ id: 'private-address', severity: 'warn', message: 'Points to a private or local network address, so it was not opened.' });
    result.verdict = verdictFor(result.findings);
    return result;
  }

  let visit;
  try {
    visit = await scanInSandbox(url.href, { allowPrivate: options.allowPrivate, ...options.sandbox });
  } catch (error) {
    result.sandbox = 'failed';
    result.findings.push({ id: 'sandbox-failed', severity: 'info', message: `The sandbox couldn't open the link (${error.message.split('\n')[0]}).` });
    return result;
  }

  result.sandbox = 'done';
  result.finalUrl = visit.finalUrl;
  result.chain = visit.chain;
  result.page = visit.page;
  result.screenshot = visit.screenshot;
  result.findings.push(...(await analyzeVisit(url, visit, options)));
  result.verdict = verdictFor(result.findings);
  return result;
}

/** Turn what the sandbox saw into findings. */
export async function analyzeVisit(startUrl, visit, options = {}) {
  const findings = [];
  const startHost = cleanHost(startUrl);
  const seen = new Set([startHost]);

  if (visit.chain.length > 1) {
    findings.push({ id: 'redirects', severity: 'info', message: `Went through ${visit.chain.length - 1} redirect${visit.chain.length > 2 ? 's' : ''} before landing on ${hostOf(visit.finalUrl) ?? 'the final page'}.` });
  }

  // Run the quick checks on every hop: an IP grabber hiding behind a shortener shows up here.
  for (const hop of visit.chain.slice(1)) {
    const hopUrl = parseLink(hop.url);
    if (!hopUrl) continue;
    const host = cleanHost(hopUrl);
    if (seen.has(host)) continue;
    seen.add(host);
    const hopCheck = await checkLink(hop.url, { safeBrowsing: false });
    for (const finding of hopCheck.findings) {
      if (finding.severity === 'info') continue;
      findings.push({ ...finding, id: `hop-${finding.id}`, message: `Redirects to ${host}: ${finding.message}` });
    }
  }

  // Ask Google about the final page too, if it's somewhere new.
  const finalParsed = parseLink(visit.finalUrl);
  if (options.safeBrowsing !== false && finalParsed && cleanHost(finalParsed) !== startHost && ['http:', 'https:'].includes(finalParsed.protocol)) {
    const google = await checkSafeBrowsing(finalParsed.href, options);
    findings.push(...google.filter((finding) => finding.severity !== 'info').map((finding) => ({ ...finding, id: 'final-safe-browsing' })));
  }

  for (const download of visit.downloads) {
    const extension = (download.filename.split('.').pop() || '').toLowerCase();
    const risky = RISKY_EXTENSIONS.includes(extension);
    findings.push({ id: 'download', severity: risky ? 'warn' : 'info', message: `Tries to download "${download.filename}"${risky ? ', a file type often used to hide malware' : ''}. The sandbox blocked it.` });
  }

  if (visit.page?.hasPasswordField) {
    const finalHost = finalParsed ? cleanHost(finalParsed) : '';
    const movedDomain = finalHost && registrableDomain(finalHost) !== registrableDomain(startHost);
    if (finalParsed?.protocol === 'http:') {
      findings.push({ id: 'password-no-https', severity: 'warn', message: 'Asks for a password on an unencrypted page.' });
    } else if (movedDomain) {
      findings.push({ id: 'password-after-redirect', severity: 'warn', message: `Sends you to a sign-in page on ${finalHost}, a different site from the link you clicked. Check the address before typing anything.` });
    } else {
      findings.push({ id: 'password-field', severity: 'info', message: 'The page asks for a password.' });
    }
  }

  if (visit.blockedHosts.length > 0) {
    findings.push({ id: 'private-requests', severity: 'warn', message: 'The page tried to reach private network addresses, which normal sites never do.' });
  }

  if (visit.loadError) {
    findings.push({ id: 'load-error', severity: 'info', message: `The page didn't load fully (${visit.loadError}).` });
  }

  return findings;
}

function hostOf(link) {
  const url = parseLink(link);
  return url ? cleanHost(url) : null;
}
