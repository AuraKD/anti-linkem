# Anti-Linkem

A free link checker for gamers. Anti-Linkem catches a link before it opens in your browser and checks it for IP grabbers, fake Steam and Discord login pages, and malware downloads. Safe links go on to your browser; dangerous ones are closed with a warning.

> **Status: early development.** The link checker and a first version of the Windows app are working.

**Anti-Linkem never opens the links it checks.** It reads the address and asks reputation services about it, but nothing (not your PC, not a server of ours) ever visits the site.

## Install (Windows)

1. Download **Anti-Linkem-Setup-x.y.z.exe** from the [latest release](https://github.com/AuraKD/anti-linkem/releases/latest).
2. Run it. Windows may show "Windows protected your PC" because the installer isn't code-signed yet: click **More info**, then **Run anyway**. If your PC has **Smart App Control** turned on, Windows blocks Anti-Linkem completely until the [Microsoft Store version](docs/microsoft-store.md) is out.
3. On the **Startup** page, tick **Run Anti-Linkem when Windows starts** if you want it ready in the tray from the moment you sign in. You can change this later in the app's Settings, or in Task Manager under **Startup apps**.
4. Open Anti-Linkem, click **Make Anti-Linkem my default browser**, pick it under *Web browser*, then choose the browser safe links should open in.

### Updates
Anti-Linkem updates itself. It looks for a new release when it starts and every 6 hours, downloads it in the background, and offers **Restart and update** in the app and the tray menu. If you don't, it installs the next time you quit Anti-Linkem. Your settings, keys, history and default browser choice are kept. You can also check by hand under **Settings > Updates**.

Versions 0.1.0 and 0.1.1 can't do this yet: install the latest release over them once.

The browser extension is part of the app, so it is updated too: it reloads itself the next time it talks to the updated app.

To uninstall, use Settings > Apps. That also removes Anti-Linkem from Windows' list of browsers.

### Releasing a new version
Bump `"version"` in `package.json` and push to `main`. GitHub Actions builds the installer on Windows and attaches it to a release named after the version (you can also run the *Build Windows installer* workflow by hand from the Actions tab). Installed apps then update themselves to it. On pull requests, the *Check Windows installer* workflow builds a test copy, signs it with a throwaway certificate, and installs and runs it on Windows.

Always bump the version: apps that already have a version never download it again. Use the same version in `extension/manifest.json` and `extension/background.js` (a test checks this).

### The Microsoft Store version
Microsoft signs Store apps, so Windows trusts them. `npm run dist:store` builds the package (on Windows), and [docs/microsoft-store.md](docs/microsoft-store.md) explains how to publish it. It isn't in the Store yet.

## What it checks today

| Check | Example it catches |
| --- | --- |
| Known IP grabbers | `grabify.link`, `iplogger.org` and their disguise domains |
| Fake gaming sites | `steamcommunlty.com`, `dlscord.com`, `discord-nitro.gift`, `steamcommunity.com.trade-offer.ru` |
| Risky downloads | links ending in `.exe`, `.scr`, `.zip` and similar |
| Address tricks | bare IP addresses, look-alike characters (`xn--`), `user@host` links |
| Google Safe Browsing | sites Google lists as phishing or malware (needs a free API key) |
| VirusTotal reports | links and sites already rated by dozens of security engines (optional free key) |
| Live threat feeds | the OpenPhish phishing feed and our own [`data/rules.json`](data/rules.json), downloaded every 6 hours |
| New scam patterns | rules like "free Nitro" sites or fake Steam trade pages, updated without an app update |
| Link shorteners | `bit.ly` and others are flagged because they hide the destination |

## The Windows app

The app registers itself as a browser choice in Windows. Once you pick it as your default browser, every link you click in Discord, Steam or anywhere else comes to Anti-Linkem first:

- **Dangerous** links are closed with a red warning. They never reach your browser.
- **Suspicious** links show the reasons and let you decide.
- **Unidentified** links (nobody has rated them yet) offer a VirusTotal scan. VirusTotal's servers visit the link, never your PC. Scanned links become visible to other VirusTotal users.
- **Safe** links go straight on to the browser you chose (Chrome, Edge, Firefox, Opera GX...).
- **History** counts how often each link shows up and tags links that keep coming back as **RECURRING**.
- **Report last link** (tray icon) opens a GitHub report with the link in a safe, unclickable form.

## Links inside your browser

Being the default browser only catches links clicked in *other* apps. The **Anti-Linkem browser extension** (in [`extension/`](extension)) catches links you click on web pages too, like the ones under a YouTube video. It works in Chrome, Edge, Brave and Opera.

When you click a link to another site, the extension holds it and asks the Anti-Linkem app on your PC. Safe links then open where they normally would (usually a new tab). For anything else, the Anti-Linkem window appears with the reasons. The extension never opens a link to check it.

To add it, open **Settings > Links inside your browser** in the app and follow the steps. It isn't in the Chrome Web Store yet, so your browser needs Developer mode turned on.

Good to know:

- The app has to be running. If it isn't, the page says the link wasn't checked and asks what to do.
- Links within the site you're already on aren't checked.
- It covers left clicks, middle clicks and Ctrl+clicks on links. It does **not** cover right-click > *Open link in new tab*, addresses you type, or pages that a site opens by itself with a script.
- Links wrapped by YouTube, Google, Bing, Facebook, Instagram, Steam and Reddit are unwrapped, so the real destination is checked. Short links (`bit.ly`, `t.co`) still hide theirs.

### Run it from source

You need [Node.js](https://nodejs.org/) 22 or newer and Git.

```sh
git clone https://github.com/AuraKD/anti-linkem.git
cd anti-linkem
npm install
npm start
```

Then, in the app:

1. Click **Make Anti-Linkem my default browser** and choose Anti-Linkem under *Web browser* in Windows Settings.
2. Open **Settings**, pick the browser safe links should open in, and paste your API keys (stored encrypted on your PC).

To undo, pick your normal browser again in Windows Settings.

Build an installer with `npm run dist` (it appears in the `dist` folder).

## Command-line checker

```sh
npm run check -- grabify.link/abc123
npm run check -- https://steamcommunity.com/id/gaben --json
```

The command exits with `0` when no threats are found, `1` for suspicious and `2` for dangerous. Add `--offline` to skip the Google lookup.

Run the tests with `npm test`.

## API keys

Keys are optional but make the checks much stronger. **Beginner guide: [docs/api-keys.md](docs/api-keys.md)**, which is also built into the app (Settings → *How do I get one?*, then *Test*).

Enter keys in the app's Settings (encrypted on your PC), or for the command line put them in a `.env` file (see `.env.example`). **Do not show your keys or share them with anyone, under any circumstances**, and never put them in the code or in `.env.example`. See the guide for what can happen if a key leaks.

### Google Safe Browsing

1. Open the [Safe Browsing API page](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com) in Google Cloud and click **Enable** (create a project if asked).
2. Go to **APIs & Services → Credentials → Create credentials → API key**. Restrict the key to the Safe Browsing API.
3. Copy `.env.example` to `.env` and paste the key after `GOOGLE_SAFE_BROWSING_KEY=`.

The free Safe Browsing API is for [non-commercial use only](https://developers.google.com/safe-browsing/reference/Appropriate.Usage), which fits a free app.

### VirusTotal

Sign up at [virustotal.com](https://www.virustotal.com/), then copy your API key from your profile menu. The free key allows 4 lookups a minute and 500 a day, which is plenty for one person.

## Project layout

```
app/main.js              Windows app: link intake, decisions, tray
app/renderer/            the app's screens
app/windows.js           browser registration and hand-off to your browser
app/updates.js           downloads and installs new versions of the app
app/storeApp.js          what differs in the Microsoft Store version
build/store/             the Store version's manifest and Windows test
app/browserLink.js       answers the browser extension (this PC only)
extension/               the Chrome/Edge extension
app/history.js           local history and recurring-link detection
app/feedsUpdater.js      downloads threat feeds and rules every 6 hours
data/rules.json          scam patterns and blocklist every app downloads
bin/anti-linkem.js       command-line tool
src/index.js             checkLink(): runs every check and returns a verdict
src/url.js               link parsing helpers
src/checks/address.js    checks on the link's text
src/checks/lists.js      IP grabbers, trackers, shorteners
src/checks/lookalike.js  fake gaming-brand sites
src/checks/safeBrowsing.js  Google Safe Browsing lookup
src/checks/virustotal.js    VirusTotal reports and on-request scans
src/checks/feeds.js         threat feeds and rules
src/data/lists.js        the domain lists
test/                    tests (node --test)
```

## Roadmap

1. ~~Link checker on the command line~~
2. ~~Windows app (Electron) that you set as your default browser~~ (first version)
3. List server: shared blocklist from reports, recurring-link counts across users, URLhaus feed
4. Asking shorteners (Bitly first) where a short link points, without opening it
5. ~~Chrome and Edge extension~~ (works; not in the web stores yet)
6. Microsoft Store version, signed by Microsoft (built; needs a developer account), and public release

## Privacy

No accounts, no tracking, no server of ours. See the [privacy policy](docs/privacy.md).

## Found a bad link it misses?

Use **Report last link** in the app, or open an issue with the link written like `grabify[.]link/abc` so nobody clicks it by accident.

## Adding a new scam pattern

Edit [`data/rules.json`](data/rules.json): add a site under `domains`, or a regular expression under `patterns`. Every installed app picks up the change within 6 hours. Run `npm test` first; it checks that every pattern compiles and that real Steam, Discord and Epic sites are never matched.
