# Anti-Linkem privacy policy

_Last updated: 27 December 2026_

Anti-Linkem is a free, open source link checker for Windows, made by AuraKD. There are no accounts, ads, analytics or tracking, and Anti-Linkem has no server of its own. The people who make it never receive your links, history, settings or keys.

## What stays on your PC

- Your settings, and your history of checked links (a link can contain personal information).
- Your Google Safe Browsing and VirusTotal keys, encrypted by Windows.
- A small log file for solving problems. It holds checked links without the part after `?` or `#`.

You can delete single links or the whole history under **History**, and replace your keys under **Settings**. **Settings > Open log folder** opens the folder where all of this is kept; delete that folder to remove everything.

## What is sent, and to whom

Anti-Linkem never opens a link to check it. It asks these services about the link instead:

| Service | What it gets | When |
| --- | --- | --- |
| Google Safe Browsing | the link and your key | only if you added a Google key |
| VirusTotal | the link and your key | only if you added a VirusTotal key |
| VirusTotal scan | the link. VirusTotal visits it, and **other VirusTotal users can see it** | only when you ask for a scan |
| GitHub and OpenPhish | nothing about you or your links; Anti-Linkem downloads its threat lists there | every 6 hours |
| GitHub (updates) | nothing about you or your links | only the version downloaded from GitHub; the Microsoft Store version is updated by the Store |

Like any website, these services see your IP address. Their own policies apply: [Google](https://policies.google.com/privacy), [VirusTotal](https://docs.virustotal.com/docs/privacy-policy), [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement), [OpenPhish](https://openphish.com/).

**Report last link** opens a GitHub page in your browser with the link filled in. Nothing is sent until you submit it there. Reports are public.

If you add no keys, your links aren't sent to any of these services: every check happens on your PC.

## The browser extension

The extension sends the links you click to the Anti-Linkem app on the same PC, and nowhere else. It doesn't record the pages you visit.

## Questions

Open an issue at [github.com/AuraKD/anti-linkem/issues](https://github.com/AuraKD/anti-linkem/issues). Issues are public, so leave out personal details.
