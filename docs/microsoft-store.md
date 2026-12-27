# Publishing Anti-Linkem in the Microsoft Store

Windows 11's **Smart App Control** blocks apps that aren't signed, with no way to allow a single app. Microsoft signs every app package it publishes in the Store, for free, so the Store version isn't blocked.

## 1. Make a developer account (once)

Go to [storedeveloper.microsoft.com](https://storedeveloper.microsoft.com) and sign up as an **individual** with a personal Microsoft account. It's free. Microsoft checks a government ID and a selfie. Choose the publisher name people will see in the Store, for example `AuraKD`.

## 2. Reserve the name

In [Partner Center](https://partner.microsoft.com/dashboard), create a new **MSIX or PWA app** and reserve a name. Ours is **AntiLinkem**, because Anti-Linkem was taken. `displayName` in `build.appx` must be exactly the reserved name, or the Store refuses the package.

Then open **Product identity** and copy three values into `build.appx` in `package.json`. They aren't secret.

| Partner Center | package.json |
| --- | --- |
| Package/Identity/Name | `identityName` |
| Package/Identity/Publisher | `publisher` |
| Package/Properties/PublisherDisplayName | `publisherDisplayName` |

They are filled in already. The Store refuses a package whose values don't match.

## 3. Get the package

The *Build Microsoft Store package* workflow builds it, tries it out on Windows, and keeps it as the **Anti-Linkem-Store** artifact. Unzip it to get `Anti-Linkem-Store-x.y.z.appx`. It isn't signed yet, so it can't be installed by double-clicking; the Store signs it.

## 4. Submit it

- **Visibility:** choose **Private audience** first, with a group that has your own Microsoft account's email. Only you can see and install it, so you can test it. Switch to **Public audience** in a later submission. It can't go back to private after that.
- **Price:** free. **Category:** Security.
- **Privacy policy:** `https://github.com/AuraKD/anti-linkem/blob/main/docs/privacy.md` (it must be on `main` first).
- **Start of the description:** "Optional: checking links inside Chrome, Edge, Brave or Opera needs the Anti-Linkem browser extension, which comes with the app."
- **Why it needs `runFullTrust`:** "Anti-Linkem is a desktop (Electron) app. When the user picks it as their default browser, it checks each clicked link against threat lists and then starts the user's own browser with the safe link. Finding and starting other desktop browsers needs full trust."
- **Notes for certification:** "Anti-Linkem isn't a browser and never loads web pages. To test: open Settings, choose a browser, then paste https://example.com on the Home screen. Paste grabify.link/test to see a blocked link. API keys are optional."

## 5. Switch from the older version

Uninstall the version from GitHub first (Settings > Apps > Installed apps), then install from the Store and pick **AntiLinkem** as the default browser.

## Later releases

Bump the version as usual (the Store shows the first number one higher, because it doesn't accept versions that start with 0: app 0.2.0 is package 1.2.0.0). Then upload the new package as an update in Partner Center. The Store updates everyone's app.

## What differs in the Store version

| | GitHub installer | Microsoft Store |
| --- | --- | --- |
| Name in Windows (Start menu, Default apps, Startup apps) | Anti-Linkem | AntiLinkem |
| Smart App Control | blocked (not signed) | allowed (signed by Microsoft) |
| Updates | from GitHub releases | from the Store |
| Run on startup | installer page and Settings | Windows' Startup apps list; Settings has a button for it. Off at first |
| Browser extension folder | in the app's folder | `Anti-Linkem extension` in your user folder (delete it by hand after uninstalling) |
