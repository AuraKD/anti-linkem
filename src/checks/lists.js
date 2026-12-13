import { IP_LOGGERS, TRACKERS, SHORTENERS } from '../data/lists.js';
import { findInSet } from '../url.js';

/** Check the host against known IP loggers, trackers and link shorteners. */
export function checkLists(host) {
  const findings = [];

  const logger = findInSet(host, IP_LOGGERS);
  if (logger) {
    findings.push({ id: 'ip-logger', severity: 'danger', message: `This link goes through ${logger}, an IP grabber that records your IP address and rough location when you click.` });
  }

  const tracker = findInSet(host, TRACKERS);
  if (tracker) {
    findings.push({ id: 'tracker', severity: 'warn', message: `${tracker} records who opens the link, including your IP address.` });
  }

  const shortener = findInSet(host, SHORTENERS);
  if (shortener) {
    findings.push({ id: 'shortener', severity: 'info', message: `${shortener} is a link shortener, so the real destination is hidden. A later version will follow it safely to see where it ends up.` });
  }

  return findings;
}
