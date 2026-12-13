import { RISKY_EXTENSIONS } from '../data/lists.js';
import { isIpAddress } from '../url.js';

const SAFE_SCHEMES = new Set(['http:', 'https:']);

/**
 * Checks that only read the link's text. Nothing here contacts the site.
 * @param {URL} url
 * @param {string} host cleaned hostname
 */
export function checkAddress(url, host) {
  const findings = [];

  if (!SAFE_SCHEMES.has(url.protocol)) {
    findings.push({ id: 'unsafe-scheme', severity: 'danger', message: `This isn't a web link (it starts with "${url.protocol}"). Links like this can run code or open files.` });
    return findings;
  }

  if (isIpAddress(host)) {
    findings.push({ id: 'raw-ip', severity: 'warn', message: 'Goes to a bare IP address instead of a website name. Real sites almost never do this.' });
  }

  if (host.split('.').some((label) => label.startsWith('xn--'))) {
    findings.push({ id: 'punycode', severity: 'warn', message: 'The address uses special characters that can make a fake site look like a real one (for example a Cyrillic "а" instead of "a").' });
  }

  if (url.username || url.password) {
    findings.push({ id: 'userinfo', severity: 'warn', message: 'The link hides its real destination after an "@" sign. Everything before the "@" is ignored by the browser.' });
  }

  const rawSegment = url.pathname.split('/').pop() || '';
  let lastSegment;
  try {
    lastSegment = decodeURIComponent(rawSegment).toLowerCase();
  } catch {
    lastSegment = rawSegment.toLowerCase();
  }
  const extension = lastSegment.includes('.') ? lastSegment.split('.').pop() : '';
  if (RISKY_EXTENSIONS.includes(extension)) {
    findings.push(riskyDownload(url, host, extension));
  }

  if (url.port && !['80', '443'].includes(url.port)) {
    findings.push({ id: 'odd-port', severity: 'info', message: `Uses an unusual port (${url.port}).` });
  }

  if (url.protocol === 'http:') {
    findings.push({ id: 'no-https', severity: 'info', message: 'Not encrypted (http instead of https).' });
  }

  if (host.split('.').length > 5) {
    findings.push({ id: 'many-subdomains', severity: 'info', message: 'Has an unusually long chain of subdomains.' });
  }

  return findings;
}

// Anti-Linkem's own installers, published by GitHub Actions on its official repository.
const OWN_RELEASES = /^\/AuraKD\/anti-linkem\/releases\/download\/[^/]+\/Anti-Linkem-Setup-[\w.-]+\.exe$/i;

function riskyDownload(url, host, extension) {
  if (host === 'github.com' && OWN_RELEASES.test(url.pathname)) {
    return { id: 'own-installer', severity: 'info', message: 'This is the official Anti-Linkem installer from its GitHub releases.' };
  }
  return { id: 'risky-download', severity: 'warn', message: `Downloads a .${extension} file. Fake cheats, mods and game betas often hide password stealers in files like this.` };
}
