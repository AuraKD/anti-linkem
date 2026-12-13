// Domain lists used by the checks. Keep entries lowercase, without "www.".
// These lists are a starting point; reports from users will grow them over time.

/** Services whose main purpose is recording the IP address of whoever clicks. */
export const IP_LOGGERS = new Set([
  // Grabify and some of its disguise domains
  'grabify.link',
  'grabify.org',
  'joinmy.site',
  'stopify.co',
  'leancoding.co',
  'quickmessage.us',
  'spottyfly.com',
  'crabrave.pw',
  'lovebird.guru',
  'trulove.guru',
  'dateing.club',
  'otherhalf.life',
  'shrekis.life',
  'datasig.io',
  'datauth.io',
  'headshot.monster',
  'gaming-at-my.best',
  'progaming.monster',
  'yourmy.monster',
  'screenshare.host',
  'imageshare.best',
  'screenshot.best',
  'gamingfun.me',
  'catsnthings.fun',
  'catsnthing.com',
  'bmwforum.co',
  'freegiftcards.co',
  'myprivate.pics',
  // IPLogger and its disguise domains
  'iplogger.org',
  'iplogger.com',
  'iplogger.ru',
  'iplogger.co',
  'iplogger.info',
  '2no.co',
  'yip.su',
  'iplis.ru',
  'ezstat.ru',
  // Others
  'blasze.com',
  'blasze.tk',
  'ps3cfw.com',
  'whatstheirip.com',
]);

/** Services that log visitors but have legitimate uses (e.g. security "canary" links). */
export const TRACKERS = new Set([
  'canarytokens.com',
  'canarytokens.org',
]);

/** Link shorteners hide the real destination until the redirect is followed. */
export const SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'is.gd',
  'v.gd',
  'cutt.ly',
  'rb.gy',
  'ow.ly',
  'shorturl.at',
  'tiny.cc',
  'buff.ly',
  'rebrand.ly',
  'bl.ink',
  's.id',
  't.ly',
  'lnkd.in',
  'shorte.st',
  'adf.ly',
]);

/**
 * Real domains of gaming brands that scammers copy. Each brand lists the
 * words a fake site tends to borrow and the domains that genuinely belong to it.
 */
export const GAMING_BRANDS = [
  { name: 'Steam', words: ['steamcommunity', 'steampowered', 'steam'], official: ['steamcommunity.com', 'steampowered.com', 'steamstatic.com', 'steamgames.com', 'steam.tv', 'valvesoftware.com'] },
  { name: 'Discord', words: ['discord', 'discordapp'], official: ['discord.com', 'discord.gg', 'discord.gift', 'discordapp.com', 'discordapp.net', 'discord.media', 'discord.new', 'discordstatus.com', 'discord.dev'] },
  { name: 'Epic Games', words: ['epicgames', 'fortnite'], official: ['epicgames.com', 'fortnite.com', 'unrealengine.com', 'epicgames.dev'] },
  { name: 'Riot Games', words: ['riotgames', 'leagueoflegends', 'playvalorant', 'valorant'], official: ['riotgames.com', 'leagueoflegends.com', 'playvalorant.com', 'riotcdn.net'] },
  { name: 'Roblox', words: ['roblox'], official: ['roblox.com', 'rbxcdn.com'] },
  { name: 'Minecraft', words: ['minecraft'], official: ['minecraft.net', 'minecraft.com', 'mojang.com'] },
  { name: 'Battle.net', words: ['battlenet', 'blizzard'], official: ['battle.net', 'blizzard.com'] },
  { name: 'Twitch', words: ['twitch'], official: ['twitch.tv', 'twitchcdn.net', 'ttvnw.net'] },
  { name: 'FACEIT', words: ['faceit'], official: ['faceit.com'] },
  { name: 'Xbox', words: ['xbox'], official: ['xbox.com', 'microsoft.com', 'live.com'] },
  { name: 'PlayStation', words: ['playstation'], official: ['playstation.com', 'playstation.net', 'sony.com'] },
];

/** Bait words often paired with a brand name on scam pages. */
export const BAIT_WORDS = ['nitro', 'gift', 'free', 'giveaway', 'skin', 'skins', 'trade', 'airdrop', 'promo', 'reward', 'claim', 'vote', 'verify', 'login', 'bonus'];

/** File types that run code on Windows or commonly hide malware. */
export const RISKY_EXTENSIONS = ['exe', 'scr', 'bat', 'cmd', 'msi', 'jar', 'vbs', 'ps1', 'dll', 'lnk', 'hta', 'iso', 'img', 'zip', 'rar', '7z', 'apk'];

/** Second-level suffixes where the registrable domain has three labels (e.g. example.co.uk). */
export const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'com.au', 'net.au', 'org.au',
  'co.nz', 'co.jp', 'co.kr', 'co.in', 'co.za',
  'com.br', 'com.mx', 'com.ar', 'com.tr', 'com.cn', 'com.ru',
]);
