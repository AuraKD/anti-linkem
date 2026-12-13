import { GAMING_BRANDS, BAIT_WORDS } from '../data/lists.js';
import { hostMatches, registrableDomain } from '../url.js';

// Characters scammers swap in because they look alike at a glance.
const CONFUSABLES = [
  [/rn/g, 'm'],
  [/vv/g, 'w'],
  [/cl/g, 'd'],
  [/0/g, 'o'],
  [/1/g, 'l'],
  [/3/g, 'e'],
  [/4/g, 'a'],
  [/5/g, 's'],
  [/7/g, 't'],
  [/i/g, 'l'], // "dlscord" vs "discord": compare both as "l"
];

/** Turn look-alike characters into one canonical form so "dlscord" ~ "discord". */
export function normalize(text) {
  let out = text.toLowerCase().replace(/[-_.]/g, '');
  for (const [pattern, replacement] of CONFUSABLES) out = out.replace(pattern, replacement);
  return out;
}

/** Classic edit distance: how many single-letter changes turn a into b. */
export function editDistance(a, b) {
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = temp;
    }
  }
  return prev[b.length];
}

function isOfficial(host, brand) {
  return brand.official.some((domain) => hostMatches(host, domain));
}

/** True when the host genuinely belongs to one of the gaming brands we protect. */
export function isOfficialGamingHost(host) {
  return GAMING_BRANDS.some((brand) => isOfficial(host, brand));
}

/** The registrable name without its ending: "steamcommunity.ru" -> "steamcommunity". */
function mainLabel(host) {
  const domain = registrableDomain(host);
  return domain.split('.')[0];
}

/**
 * Look for sites pretending to be a gaming brand. Returns a list of findings.
 */
export function checkLookalikes(host) {
  const findings = [];
  const label = mainLabel(host);
  const normLabel = normalize(label);
  const normHost = normalize(host);
  const hostWords = host.split(/[.\-_]/);
  const hasBait = BAIT_WORDS.some((word) => hostWords.includes(word) || host.includes(word));

  for (const brand of GAMING_BRANDS) {
    if (isOfficial(host, brand)) continue;

    // 1. An official domain tucked in front of someone else's: steamcommunity.com.trade-offer.ru
    const tucked = brand.official.find((domain) => host.includes(`${domain}.`) || host.includes(`${domain}-`));
    if (tucked) {
      findings.push({ id: 'brand-in-subdomain', severity: 'danger', message: `Starts with "${tucked}" but actually belongs to ${registrableDomain(host)}. This is a common trick to fake ${brand.name}.` });
      continue;
    }

    for (const official of brand.official) {
      const officialLabel = official.split('.')[0];
      if (officialLabel.length < 6) continue; // short names give too many false alarms
      const normOfficial = normalize(officialLabel);

      // 2. Same name, different ending (steamcommunity.ru) or swapped letters (dlscord.com)
      if (normLabel === normOfficial) {
        findings.push({ id: 'brand-lookalike', severity: 'danger', message: `Looks like ${official}, but it is ${registrableDomain(host)}. This is not a real ${brand.name} site.` });
        break;
      }
      // 3. One or two letters off (steamcomunity.com, steamcommunnity.com)
      const allowed = normOfficial.length >= 9 ? 2 : 1;
      const distance = editDistance(normLabel, normOfficial);
      if (distance > 0 && distance <= allowed) {
        findings.push({ id: 'brand-typo', severity: 'danger', message: `"${registrableDomain(host)}" is a misspelling of ${official}. Fake ${brand.name} sites use names like this to steal accounts.` });
        break;
      }
    }
    if (findings.some((f) => f.severity === 'danger')) continue;

    // 4. Brand word plus bait word: discord-nitro.gift, free-steam-skins.xyz
    const brandWord = brand.words.find((word) => normHost.includes(normalize(word)));
    if (brandWord && hasBait) {
      findings.push({ id: 'brand-bait', severity: 'danger', message: `Uses the ${brand.name} name with bait words like "free", "gift" or "nitro", but isn't run by ${brand.name}.` });
      continue;
    }
    // 5. Long brand name used by an unrelated site (fan sites, forums): a note, not a warning
    if (brandWord && brandWord.length >= 8) {
      findings.push({ id: 'brand-name-used', severity: 'info', message: `Uses the ${brand.name} name but isn't an official ${brand.name} site.` });
    }
  }
  return findings;
}
