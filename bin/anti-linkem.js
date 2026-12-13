#!/usr/bin/env node
// Command-line link checker: node bin/anti-linkem.js <link> [--json] [--offline]

import { checkLink, VERDICTS } from '../src/index.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const offline = args.includes('--offline');
const links = args.filter((arg) => !arg.startsWith('--'));

if (links.length === 0 || args.includes('--help')) {
  console.log(`Anti-Linkem: check a link before you open it.

Usage:
  npm run check -- <link> [more links] [--json] [--offline]

Options:
  --json      print the result as JSON
  --offline   skip the Google Safe Browsing lookup`);
  process.exit(links.length === 0 && !args.includes('--help') ? 3 : 0);
}

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);

const LABELS = {
  [VERDICTS.SAFE]: paint('32;1', 'NO KNOWN THREATS'),
  [VERDICTS.SUSPICIOUS]: paint('33;1', 'SUSPICIOUS'),
  [VERDICTS.DANGEROUS]: paint('31;1', 'DANGEROUS'),
};
const MARKS = { danger: paint('31', '✖'), warn: paint('33', '!'), info: paint('2', '·') };
const EXIT = { [VERDICTS.SAFE]: 0, [VERDICTS.SUSPICIOUS]: 1, [VERDICTS.DANGEROUS]: 2 };

let worst = 0;
const results = [];
for (const link of links) {
  const result = await checkLink(link, { safeBrowsing: !offline });
  results.push(result);
  worst = Math.max(worst, EXIT[result.verdict]);
}

if (json) {
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
} else {
  for (const result of results) {
    console.log(`\n${LABELS[result.verdict]}  ${result.url ?? result.input}`);
    for (const finding of result.findings) console.log(`  ${MARKS[finding.severity]} ${finding.message}`);
    if (result.findings.length === 0) console.log(`  ${MARKS.info} Nothing suspicious found in the address.`);
  }
  console.log('');
}

process.exit(worst);
