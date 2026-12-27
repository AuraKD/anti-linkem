import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decide, defang } from '../app/decide.js';
import { emptyHistory, recordCheck, lookup, listHistory, isRecurring } from '../app/history.js';
import { exeFromCommand, parseDefaultValue, parseSubkeys, findBrowsers, isStartupDisabled, runsOnStartup, setRunOnStartup } from '../app/windows.js';

const base = { vtKeySet: true, vtKnown: true, seenSafeBefore: false, autoOpenSafe: true };

test('decide: danger blocks, warnings ask, unknown offers a scan, clean opens', () => {
  assert.equal(decide({ ...base, findings: [{ severity: 'danger' }, { severity: 'warn' }] }), 'block');
  assert.equal(decide({ ...base, findings: [{ severity: 'warn' }] }), 'review');
  assert.equal(decide({ ...base, findings: [], vtKnown: false }), 'unknown');
  assert.equal(decide({ ...base, findings: [], vtKnown: false, seenSafeBefore: true }), 'open');
  assert.equal(decide({ ...base, findings: [], vtKeySet: false, vtKnown: false }), 'open');
  assert.equal(decide({ ...base, findings: [{ severity: 'info' }] }), 'open');
  assert.equal(decide({ ...base, findings: [], autoOpenSafe: false }), 'safe');
});

test('defang makes links unclickable', () => {
  assert.equal(defang('https://grabify.link/abc'), 'hxxps://grabify[.]link/abc');
});

test('history counts links and flags recurring ones', () => {
  const history = emptyHistory();
  const day = 24 * 60 * 60 * 1000;
  const t0 = Date.UTC(2026, 11, 13);
  let entry = recordCheck(history, { link: 'https://Example.com/x#frag', host: 'example.com', verdict: 'safe' }, t0);
  assert.equal(entry.count, 1);
  assert.equal(entry.recurring, false);
  recordCheck(history, { link: 'https://example.com/x/', host: 'example.com', verdict: 'safe' }, t0 + day);
  entry = recordCheck(history, { link: 'https://example.com/x', host: 'example.com', verdict: 'suspicious' }, t0 + 2 * day);
  assert.equal(entry.count, 3, 'same link despite case, fragment and trailing slash');
  assert.equal(entry.recurring, true);
  assert.equal(entry.lastVerdict, 'suspicious');
  assert.equal(isRecurring(entry, t0 + 30 * day), false, 'old visits stop counting');
  assert.equal(lookup(history, 'https://example.com/x').count, 3);
  assert.equal(history.sites['example.com'].count, 3);
  recordCheck(history, { link: 'https://other.example/', host: 'other.example', verdict: 'safe' }, t0 + 3 * day);
  assert.equal(listHistory(history, {}, t0 + 3 * day)[0].host, 'other.example');
  assert.equal(listHistory(history, { query: 'example.com' }, t0).length, 1);
});

test('windows registry parsing', () => {
  assert.equal(exeFromCommand('"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --single-argument %1'), 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
  assert.equal(exeFromCommand('C:\\Firefox\\firefox.exe -osint'), 'C:\\Firefox\\firefox.exe');
  const output = '\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome\r\n    (Default)    REG_SZ    Google Chrome\r\n';
  assert.equal(parseDefaultValue(output), 'Google Chrome');
  assert.equal(parseDefaultValue('nothing here'), null);
});

test('browser detection reads the full hive names Windows prints', () => {
  const output = [
    '',
    'HKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome',
    'HKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Microsoft Edge',
    'HKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome\\shell',
    '',
  ].join('\r\n');
  assert.deepEqual(parseSubkeys(output), [
    'HKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome',
    'HKEY_LOCAL_MACHINE\\SOFTWARE\\Clients\\StartMenuInternet\\Microsoft Edge',
  ]);
});

test('browser detection falls back to the usual install folders', async () => {
  const browsers = await findBrowsers({ exists: (path) => /msedge\.exe$|Opera GX/.test(path) });
  const names = browsers.map((b) => b.name);
  assert.ok(names.includes('Microsoft Edge'));
  assert.ok(names.includes('Opera GX'));
  assert.equal(new Set(browsers.map((b) => b.path.toLowerCase())).size, browsers.length, 'no duplicates');
});

// A stand-in for reg.exe that keeps values in memory.
function fakeRegistry(values = {}) {
  const reg = async (verb, key, _v, name, ...rest) => {
    const id = `${key.split('\\').slice(-2).join('\\')}|${name}`;
    if (verb === 'add') values[id] = `    ${name}    ${rest[1]}    ${rest[3]}`;
    else if (!(id in values)) throw new Error('unable to find the specified registry key or value');
    else if (verb === 'delete') delete values[id];
    return { stdout: values[id] ?? '' };
  };
  return { reg, values };
}
const RUN = 'CurrentVersion\\Run|Anti-Linkem';
const APPROVED = 'StartupApproved\\Run|Anti-Linkem';

test('run on startup: turning it on and off writes and removes the Windows entry', async () => {
  const { reg, values } = fakeRegistry();
  assert.equal(await runsOnStartup(reg), false);
  await setRunOnStartup(true, '"C:\\Apps\\Anti-Linkem.exe"', reg);
  assert.match(values[RUN], /"C:\\Apps\\Anti-Linkem\.exe" --startup$/);
  assert.equal(await runsOnStartup(reg), true);
  await setRunOnStartup(false, '', reg);
  assert.deepEqual(values, {});
  await setRunOnStartup(false, '', reg); // already off: no error
});

test('run on startup: respects "Disabled" in Task Manager until turned on again', async () => {
  assert.equal(isStartupDisabled('    Anti-Linkem    REG_BINARY    030000001A2B3C4D5E6FDB01'), true);
  assert.equal(isStartupDisabled('    Anti-Linkem    REG_BINARY    020000000000000000000000'), false);
  const { reg, values } = fakeRegistry();
  await setRunOnStartup(true, '"C:\\Apps\\Anti-Linkem.exe"', reg);
  values[APPROVED] = '    Anti-Linkem    REG_BINARY    030000001A2B3C4D5E6FDB01';
  assert.equal(await runsOnStartup(reg), false);
  await setRunOnStartup(true, '"C:\\Apps\\Anti-Linkem.exe"', reg);
  assert.equal(await runsOnStartup(reg), true);
});
