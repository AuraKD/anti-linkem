# Anti-Linkem

A free link checker for gamers. Anti-Linkem catches a link before it opens in your browser and checks it for IP grabbers, fake Steam and Discord login pages, and malware downloads. Safe links go on to your browser; dangerous ones are closed with a warning.

> **Status: early development.** Two pieces exist so far: a quick link checker (`npm run check`) that never visits the site, and a checking server with a sandbox that opens links on a cloud machine so your own IP is never exposed.

## What it checks today

| Check | Example it catches |
| --- | --- |
| Known IP grabbers | `grabify.link`, `iplogger.org` and their disguise domains |
| Fake gaming sites | `steamcommunlty.com`, `dlscord.com`, `discord-nitro.gift`, `steamcommunity.com.trade-offer.ru` |
| Risky downloads | links ending in `.exe`, `.scr`, `.zip` and similar |
| Address tricks | bare IP addresses, look-alike characters (`xn--`), `user@host` links |
| Google Safe Browsing | sites Google lists as phishing or malware (needs a free API key) |
| Link shorteners | `bit.ly` and others are followed by the sandbox to reveal the real destination |
| Hidden redirects (server only) | every hop of a redirect chain, including page and script redirects, is checked |
| Fake sign-in pages (server only) | a password box on a different site from the link you clicked |
| Sneaky downloads (server only) | files that start downloading, even without `.exe` in the link (blocked in the sandbox) |

## Try it

You need [Node.js](https://nodejs.org/) 22 or newer.

```sh
git clone https://github.com/AuraKD/anti-linkem.git
cd anti-linkem
npm run check -- grabify.link/abc123
npm run check -- https://steamcommunity.com/id/gaben --json
```

The command exits with `0` when no threats are found, `1` for suspicious and `2` for dangerous. Add `--offline` to skip the Google lookup.

Run the tests with `npm test`. The sandbox tests use a tiny local test website and need Chromium (`npx playwright install chromium` once); without it they are skipped.

## The checking server

The server runs the quick checks, then opens the link in a throwaway Chromium, follows every redirect, takes a screenshot and blocks downloads. **Run it on a cloud server, not your own PC.** On your PC the sandbox would visit links from your IP address, which is exactly what Anti-Linkem is meant to prevent.

```sh
docker build -t anti-linkem .
docker run -d --init --ipc=host -p 8787:8787 \
  -e GOOGLE_SAFE_BROWSING_KEY=your-key \
  -e ANTI_LINKEM_TOKEN=pick-a-long-random-secret \
  anti-linkem
```

Chromium's own sandbox is on by default. If the container can't start Chromium, either run Docker with Playwright's [seccomp profile](https://playwright.dev/docs/docker) or set `-e CHROMIUM_SANDBOX=off` (less protection).

Ask it about a link:

```sh
curl -X POST http://your-server:8787/check \
  -H "Authorization: Bearer pick-a-long-random-secret" \
  -d '{"url":"https://bit.ly/3abc"}'
```

The answer contains `verdict` (`safe`, `suspicious` or `dangerous`), `findings` (plain-English reasons), `chain` (every redirect hop), `finalUrl`, `page` (title, whether it asks for a password) and `screenshot` (a base64 JPEG).

Safety rules built into the sandbox:

- A fresh browser profile for every link, deleted straight after; downloads are refused
- Links already known to be dangerous are never opened
- Password-reset, sign-in and other one-time links are not opened, so they can't be used up
- Requests to private network addresses (your router, the server itself, cloud metadata) are blocked
- Hard time limits: 15 seconds to load, 25 seconds in total, at most 15 redirects
- Results are cached in memory for 10 minutes and never written to disk

For extra protection, the cloud server's firewall should also block outgoing traffic to private address ranges.

## Turning on Google Safe Browsing

1. Open the [Safe Browsing API page](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com) in Google Cloud and click **Enable** (create a project if asked).
2. Go to **APIs & Services → Credentials → Create credentials → API key**. Restrict the key to the Safe Browsing API.
3. Copy `.env.example` to `.env` and paste the key after `GOOGLE_SAFE_BROWSING_KEY=`.

`.env` is ignored by Git, so your key stays on your PC. Never paste a key into the code. The free Safe Browsing API is for [non-commercial use only](https://developers.google.com/safe-browsing/reference/Appropriate.Usage), which fits a free app.

## Project layout

```
bin/anti-linkem.js       command-line tool (quick checks only)
server/server.js         checking server (POST /check)
server/scan.js           quick checks + sandbox visit -> one verdict
server/sandbox.js        throwaway Chromium that follows redirects and screenshots
server/networkGuard.js   blocks private network addresses
src/index.js             checkLink(): runs every check and returns a verdict
src/url.js               link parsing helpers
src/checks/address.js    checks on the link's text
src/checks/lists.js      IP grabbers, trackers, shorteners
src/checks/lookalike.js  fake gaming-brand sites
src/checks/safeBrowsing.js  Google Safe Browsing lookup
src/data/lists.js        the domain lists
test/                    tests (node --test)
```

## Roadmap

1. ~~Link checker on the command line~~
2. ~~Sandbox on a cloud server: follow redirects and take a screenshot~~ (put it online next)
3. Windows app (Electron) that you set as your default browser
4. "Report last link" and a review queue for links that slip through
5. Chrome and Edge extension

## Found a bad link it misses?

Open an issue with the link written like `grabify[.]link/abc` so nobody clicks it by accident.
