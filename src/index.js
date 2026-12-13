import { parseLink, cleanHost } from './url.js';
import { checkAddress } from './checks/address.js';
import { checkLists } from './checks/lists.js';
import { checkLookalikes } from './checks/lookalike.js';
import { checkSafeBrowsing } from './checks/safeBrowsing.js';
import { checkThreatData, applyTrusted } from './checks/feeds.js';

export const VERDICTS = {
  SAFE: 'safe',
  SUSPICIOUS: 'suspicious',
  DANGEROUS: 'dangerous',
};

/**
 * Check a link without visiting it.
 *
 * @param {string} input the link as the user clicked or pasted it
 * @param {{ safeBrowsing?: boolean, apiKey?: string, fetchImpl?: typeof fetch, threatData?: object }} options
 *   threatData: downloaded feeds and rules (see checks/feeds.js)
 * @returns {Promise<{ input: string, url: string|null, host: string|null, verdict: string, findings: Array<{id: string, severity: 'danger'|'warn'|'info', message: string}> }>}
 */
export async function checkLink(input, options = {}) {
  const url = parseLink(input);
  if (!url) {
    return {
      input,
      url: null,
      host: null,
      verdict: VERDICTS.SUSPICIOUS,
      findings: [{ id: 'unreadable', severity: 'warn', message: "This doesn't look like a valid link." }],
    };
  }

  const host = cleanHost(url);
  let findings = [...checkAddress(url, host)];

  // Only web links get the remaining checks; anything else was already flagged.
  if (url.protocol === 'http:' || url.protocol === 'https:') {
    findings.push(...checkLists(host), ...checkLookalikes(host), ...checkThreatData(url, host, options.threatData));
    findings = applyTrusted(url, findings, options.threatData);

    const alreadyDangerous = findings.some((f) => f.severity === 'danger');
    if (options.safeBrowsing !== false && !alreadyDangerous) {
      findings.push(...(await checkSafeBrowsing(url.href, options)));
    }
  }

  return { input, url: url.href, host, verdict: verdictFor(findings), findings };
}

/** Any "danger" finding makes a link dangerous; any "warn" makes it suspicious. */
export function verdictFor(findings) {
  if (findings.some((f) => f.severity === 'danger')) return VERDICTS.DANGEROUS;
  if (findings.some((f) => f.severity === 'warn')) return VERDICTS.SUSPICIOUS;
  return VERDICTS.SAFE;
}
