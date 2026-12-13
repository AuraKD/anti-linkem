// Stops the sandbox from being pointed at our own server or private networks
// (for example http://127.0.0.1 or a cloud provider's metadata address).
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

function ipv4ToNumber(ip) {
  return ip.split('.').reduce((total, part) => total * 256 + Number(part), 0);
}

const PRIVATE_V4 = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16], // includes cloud metadata 169.254.169.254
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
].map(([base, bits]) => [ipv4ToNumber(base), bits]);

/** True for loopback, private, link-local and other non-public addresses. */
export function isPrivateAddress(ip) {
  if (isIP(ip) === 4) {
    const value = ipv4ToNumber(ip);
    return PRIVATE_V4.some(([base, bits]) => {
      const size = 2 ** (32 - bits);
      return value >= base && value < base + size;
    });
  }
  if (isIP(ip) === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('::ffff:')) return isPrivateAddress(lower.slice(7));
    return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(lower);
  }
  return true; // not an IP at all: treat as unsafe
}

/**
 * Resolve a hostname and report whether every address it points to is public.
 * @returns {Promise<boolean>}
 */
export async function isPublicHost(hostname, { lookupImpl = lookup } = {}) {
  const host = hostname.replace(/^\[|\]$/g, '');
  if (isIP(host)) return !isPrivateAddress(host);
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')) return false;
  try {
    const addresses = await lookupImpl(host, { all: true, verbatim: true });
    return addresses.length > 0 && addresses.every(({ address }) => !isPrivateAddress(address));
  } catch {
    return false;
  }
}
