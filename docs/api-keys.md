# Getting your free API keys

Anti-Linkem works without keys, but two free keys make it much better at catching dangerous links:

| Key | What it adds | Time |
| --- | --- | --- |
| Google Safe Browsing | Google's list of phishing and malware sites | about 5 minutes |
| VirusTotal | Reports from dozens of security engines, and scans of links nobody has checked yet | about 2 minutes |

Both keys stay on your PC. Anti-Linkem stores them encrypted and only uses them to ask about links. It never opens the links.

> [!CAUTION]
> **Do not show your keys or share them with anyone, under any circumstances.** Only paste them into Anti-Linkem's **Settings**.
>
> If someone else gets your key:
> - They can use up your free daily limit, so Anti-Linkem stops checking your links.
> - Anything they do with it counts as you. Misuse can get your key blocked or your Google or VirusTotal account suspended.
> - If billing is turned on in your Google Cloud account and the key isn't restricted (step 4 below), they could run up charges on your account.
> - With a VirusTotal key they can post comments and votes under your name.
>
> If you think your key was seen by anyone, [delete it and make a new one](#if-a-key-leaked) straight away.

---

## Google Safe Browsing key

1. **Create a Google Cloud project.**
   Go to [console.cloud.google.com/projectcreate](https://console.cloud.google.com/projectcreate), sign in with any Google account, give the project a name (for example `anti-linkem`) and click **Create**.

2. **Turn on the Safe Browsing API.** ⚠️ *This is the step people miss most.*
   Open the [Safe Browsing API page](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com). Check that your new project is selected at the top of the page, then click the blue **Enable** button.
   If you skip this, the key exists but Google refuses every lookup.

3. **Create the key.**
   Go to [APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials), click **+ Create credentials** and choose **API key**. Copy the key. It starts with `AIza` and is about 39 characters long.

4. **Lock the key to Safe Browsing.**
   On the Credentials page, click your key's name. Under **API restrictions**, choose **Restrict key**, tick only **Safe Browsing API**, and click **Save**.
   This limits the damage if the key is ever seen by someone else: it can't be used for any other Google service.

5. **Add it to Anti-Linkem.**
   Open Anti-Linkem → **Settings**, paste the key into **Google Safe Browsing API key**, and press **Test**. You should see *"It works!"*. Then press **Save**.

The Safe Browsing API is free for non-commercial use, which fits Anti-Linkem because it's free.

## VirusTotal key

1. **Create a free account** at [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us) and confirm your email address.
2. **Copy your key** from [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) (or click your profile picture → **API key**). It's 64 letters and numbers.
3. **Add it to Anti-Linkem.** Open **Settings**, paste it into **VirusTotal API key**, press **Test**, then **Save**.

The free key allows 4 lookups a minute and 500 a day, which is plenty for one person.

---

## If the Test button shows an error

| Message | What to do |
| --- | --- |
| "The Safe Browsing API isn't turned on yet" | Do step 2 of the Google guide. Make sure the right project is selected before clicking **Enable**, then wait a few minutes. |
| "The key is restricted to a different API" | Open the key in Credentials and tick **Safe Browsing API** under API restrictions. |
| "Google says this key isn't valid" | The key was deleted or copied wrongly. Copy it again from Credentials, or create a new one. |
| "That doesn't look like a Google API key" | You may have copied something else, such as the project ID. Google keys start with `AIza`. |
| "VirusTotal says this key isn't valid" | Copy the key again from your VirusTotal API key page. |
| "Over the free limit right now" | Wait a minute. The free VirusTotal key allows 4 lookups a minute and 500 a day. |

## If a key leaked

1. **Google:** go to [Credentials](https://console.cloud.google.com/apis/credentials), click the trash icon next to the key, then create a new one (steps 3 and 4).
2. **VirusTotal:** on your [API key page](https://www.virustotal.com/gui/my-apikey), reset the key.
3. Paste the new key into Anti-Linkem's Settings.

Deleting a key from a GitHub file is not enough, because GitHub keeps the file's history. Always replace the key itself.

## For developers (command line)

The command-line checker (`npm run check`) reads keys from a `.env` file in the project folder:

1. Copy `.env.example` to a new file named exactly `.env` (Windows: `copy .env.example .env`).
2. Open `.env` in Notepad, paste your key after `GOOGLE_SAFE_BROWSING_KEY=`, and save.
3. Leave `.env.example` empty. It's uploaded to GitHub; `.env` is not.

Windows may secretly save the file as `.env.txt`. If the key isn't picked up, turn on **View → File name extensions** in File Explorer and rename the file.
