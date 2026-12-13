// Decide what happens to a clicked link. Pure function, no Electron, easy to test.
//
//   block   -> close the link and show a red warning (never opened)
//   review  -> amber screen with reasons; the user decides
//   unknown -> nobody knows this link: offer a VirusTotal scan
//   open    -> pass it straight to the user's browser
//   safe    -> show a green screen first (when auto-open is off)

/**
 * @param {{
 *   findings: Array<{severity: string}>,
 *   vtKeySet: boolean,          // can we ask VirusTotal at all?
 *   vtKnown: boolean,           // VirusTotal has a report for the link or its site
 *   seenSafeBefore: boolean,    // this exact link was checked before and found clean
 *   autoOpenSafe: boolean,
 * }} input
 */
export function decide({ findings, vtKeySet, vtKnown, seenSafeBefore, autoOpenSafe }) {
  if (findings.some((f) => f.severity === 'danger')) return 'block';
  if (findings.some((f) => f.severity === 'warn')) return 'review';
  if (vtKeySet && !vtKnown && !seenSafeBefore) return 'unknown';
  return autoOpenSafe ? 'open' : 'safe';
}

/** Show a link without making it clickable or easy to mistype: hxxps://evil[.]com/x */
export function defang(link) {
  return String(link).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}
