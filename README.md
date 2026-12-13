# Anti-Linkem

A free link checker for gamers. Anti-Linkem catches a link before it opens in your browser and checks it for IP grabbers, fake Steam and Discord login pages, and malware downloads. Safe links go on to your browser; dangerous ones are closed with a warning.

> **Status: early development.** This first piece is the link checker that will power the Windows app.

**Anti-Linkem never opens the links it checks.** It reads the address and asks reputation services about it, but nothing (not your PC, not a server of ours) ever visits the site.

## What it checks today

| Check | Example it catches |
| --- | --- |
| Known IP grabbers | `grabify.link`, `iplogger.org` and their disguise domains |
| Fake gaming sites | `steamcommunlty.com`, `dlscord.com`, `discord-nitro.gift`, `steamcommunity.com.trade-offer.ru` |
| Risky downloads | links ending in `.exe`, `.scr`, `.zip` and similar |
| Address tricks | bare IP addresses, look-alike characters (`xn--`), `user@host` links |
| Google Safe Browsing | sites Google lists as phishing or malware (needs a free API key) |
| Link shorteners | `bit.ly` and others are flagged because they hide the destination |

## Try it

You need [Node.js](https://nodejs.org/) 22 or newer.

```sh
git clone https://github.com/AuraKD/anti-linkem.git
cd anti-linkem
npm run check -- grabify.link/abc123
npm run check -- https://steamcommunity.com/id/gaben --json
```

The command exits with `0` when no threats are found, `1` for suspicious and `2` for dangerous. Add `--offline` to skip the Google lookup.

Run the tests with `npm test`.

## Turning on Google Safe Browsing

1. Open the [Safe Browsing API page](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com) in Google Cloud and click **Enable** (create a project if asked).
2. Go to **APIs & Services → Credentials → Create credentials → API key**. Restrict the key to the Safe Browsing API.
3. Copy `.env.example` to `.env` and paste the key after `GOOGLE_SAFE_BROWSING_KEY=`.

`.env` is ignored by Git, so your key stays on your PC. Never paste a key into the code. The free Safe Browsing API is for [non-commercial use only](https://developers.google.com/safe-browsing/reference/Appropriate.Usage), which fits a free app.

## Project layout

```
bin/anti-linkem.js       command-line tool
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
2. Windows app (Electron) that you set as your default browser
3. More lookups that don't open the link: VirusTotal reports, asking shorteners where a link points
4. "Report last link" and a shared blocklist for links that slip through
5. Chrome and Edge extension

## Found a bad link it misses?

Open an issue with the link written like `grabify[.]link/abc` so nobody clicks it by accident.
