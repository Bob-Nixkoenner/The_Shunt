<!-- generated from dnslists/defaults.toml - do not edit; run: go test ./dnslists -update -->
# Default DNS filter lists

These are the blocklists The Shunt uses out of the box. The levels build on each other:
**Normal** = Low + its own lists, **Paranoid** = Normal + its own lists.
Default level: **Normal** (2).

**Something missing, too much, or in the wrong level?** Open an issue or a pull request that edits
[`dnslists/defaults.toml`](../dnslists/defaults.toml) – this page is generated from it.
Lists come from [RPiList/specials](https://github.com/RPiList/specials/tree/master/Blocklisten) and from
[HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0; the `hagezi:` ones) - many thanks to both projects.
They are downloaded when used and are not part of The Shunt. HaGeZi's Light, Pro and Pro++ build on each other (each
contains the one before); the levels still use a bigger one each, which keeps Low small and costs only a little overlap.
Within a level the lists are sorted by what they are for, then by name.

## Level 1 – Low

| For | List | What it blocks | Only on |
|---|---|---|---|
| Ads and tracking | [hagezi:light](https://github.com/hagezi/dns-blocklists) | HaGeZi Multi LIGHT: basic protection against ads, trackers and telemetry, hardly ever breaks anything |  |
| Malware and phishing | [hagezi:tif.mini](https://github.com/hagezi/dns-blocklists) | HaGeZi Threat Intelligence (mini): malware, phishing and command-and-control hosts |  |
| Malware and phishing | `malware` | Known malware hosts |  |
| Malware and phishing | `Phishing-Angriffe` | Phishing sites |  |
| Scams, fake shops, spam and domain squatting | `Corona-Blocklist` | Scam and fake-shop sites that used the pandemic |  |

## Level 2 – Normal

| For | List | What it blocks | Only on |
|---|---|---|---|
| Ads and tracking | [frogeye-firstparty](https://hostfiles.frogeye.fr/firstparty-trackers.txt) | Frogeye first-party trackers (MIT): trackers hidden under a site's own subdomain (CNAME cloaking), which the other lists mostly miss |  |
| Ads and tracking | [hagezi:pro](https://github.com/hagezi/dns-blocklists) | HaGeZi Multi PRO: extended protection against ads, trackers, telemetry, scams and cryptojacking (the maintainer's recommendation) |  |
| Ads and tracking | [shunt-extra](https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/main/dnslists/shunt-extra.txt) | The Shunt's own list (dnslists/shunt-extra.txt): names the big lists miss - Apple telemetry, Google video ad insertion |  |
| Scams, fake shops, spam and domain squatting | `crypto` | Cryptojacking and crypto scams |  |
| Scams, fake shops, spam and domain squatting | `notserious` | Fake shops and dubious offers |  |
| Device and vendor telemetry | `MS-Office-Telemetry` | Microsoft Office telemetry | windows |
| Device and vendor telemetry | `Win10Telemetry` | Windows 10 telemetry | windows |

## Level 3 – Paranoid

| For | List | What it blocks | Only on |
|---|---|---|---|
| Ads and tracking | [hagezi:pro.plus](https://github.com/hagezi/dns-blocklists) | HaGeZi Multi PRO++: more aggressive than PRO, some sites may need an allow entry |  |
| Ads and tracking | [oisd-big](https://big.oisd.nl/) | OISD big (GPL-3.0, updated hourly): ads, tracking, malware - "block, don't break"; about 17 % names the other lists lack |  |
| Ads and tracking | [shunt-strict](https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/main/dnslists/shunt-strict.txt) | The Shunt's own strict list (dnslists/shunt-strict.txt): cookie consent services - the banner goes away, sites that wait for consent may stay empty |  |
| Ads and tracking | [superadblocktest](https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/main/dnslists/superadblocktest.txt) | The hosts superadblocktest.com tests (synced weekly, dnslists/superadblocktest.txt) - includes YouTube playback, Instagram and VK hosts, expect breakage |  |
| Scams, fake shops, spam and domain squatting | `DomainSquatting1` | Domain squatting, part 1 |  |
| Scams, fake shops, spam and domain squatting | `DomainSquatting2` | Domain squatting, part 2 |  |
| Scams, fake shops, spam and domain squatting | `Fake-Science` | Fake science and misinformation sites |  |
| Scams, fake shops, spam and domain squatting | `spam.mails` | Domains seen in spam mails |  |
| Adult content, gambling and youth protection | `child-protection` | Child protection |  |
| Adult content, gambling and youth protection | `DatingSites` | Dating sites |  |
| Adult content, gambling and youth protection | `gambling` | Gambling and betting |  |
| Adult content, gambling and youth protection | `pornblock1` | Adult content, part 1 |  |
| Adult content, gambling and youth protection | `pornblock2` | Adult content, part 2 |  |
| Adult content, gambling and youth protection | `pornblock3` | Adult content, part 3 |  |
| Adult content, gambling and youth protection | `pornblock4` | Adult content, part 4 |  |
| Adult content, gambling and youth protection | `pornblock5` | Adult content, part 5 |  |
| Adult content, gambling and youth protection | `pornblock6` | Adult content, part 6 |  |
| Other | `Overblock` | Very broad list - blocks a lot, expect breakage |  |
| Other | `proxies` | Public proxies and anonymizers |  |
| Other | `Streaming` | Streaming sites |  |
| Other | `SupportingRussia` | Sites supporting the Russian war of aggression |  |
