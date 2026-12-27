# Changelog

## v0.8.1-rc3

Pre-release. Since v0.8.1-rc2:

- **Disguise the WireGuard start (experimental, all systems).** A switch per tunnel (`disguise = true`), off by default: filler packets go out before each handshake, as AmneziaWG clients send them to normal WireGuard servers (one STUN packet and 6 random ones of 10 to 50 bytes, or `Jc`/`Jmin`/`Jmax`/`I1`-`I5` of the file). Nothing changes at the server. It does not help if the network blocks UDP or the port, or looks at every packet, and it is not tested against real filters. On Linux such a tunnel runs without the kernel's WireGuard and can be slower.
- **AmneziaWG files.** Their extra keys no longer end the import with "unknown key". Files that work with a normal server are taken; those that need an AmneziaWG server (`S1`-`S4`, changed `H1`-`H4`, `HeaderProtectionKey`, `RandomTrailers`) are refused with that reason.
- **Hint: this network possibly blocks WireGuard.** When a WireGuard tunnel tries for a minute without an answer although the network works (the direct DNS server answers and no other WireGuard tunnel gets through), the status says so and names what can help: port 443/udp at the server, OpenVPN over TCP, or Tor.
- **Android/Windows: a crash on a network change.** Switching between Wi-Fi and mobile data while an on-demand tunnel woke up or went to sleep could end the core ("concurrent map iteration and map write"), and with it the VPN.
- **Android/Windows: a crash when a tunnel closes.** A WireGuard or OpenVPN tunnel that went to sleep, was replaced, lost its server or was stopped while connections still sent through it could end the core ("send on closed channel"), and with it the VPN. The tunnels now have their own network layer (`internal/netstack`, in place of wireguard-go's, which still has the fault); connections that open at that moment fail at once.
- **Android/Windows: a WireGuard tunnel inside another one closes and reconnects at once.** Stopping the VPN, a network change or a reconnect waited more than 3 seconds for each such tunnel.
- **Android: incoming ports of an OpenVPN tunnel open.** They were opened only at the start, when an OpenVPN tunnel has no network yet, so they stayed closed without a word. Now they open when it has connected, and again after a new address or a restart of openvpn.
- **DNS filter (Android): one broken list no longer stops the VPN.** A list file without usable entries (an error page, a cut download) or an unreadable one made the start fail; the app then closed its VPN and, without Android's "Block connections without VPN", everything went out directly. Now such a list is skipped with a line in the log and named in the status (`filter_errors`); the other lists apply. If a list breaks while the VPN runs, the names read before stay in force, and the rest of the change (app rules, routes) is no longer refused.
- **Android: the DNS filter tab names broken lists.** A list the core cannot read is shown there, and whether it is skipped or its names from before still apply.
- **Android/Windows: a tunnel that failed at the start comes up by itself.** With the device offline when the VPN started, the name of a WireGuard server did not resolve and the tunnel stayed dead until the VPN was restarted (tunnels with inbound ports, tunnels that carry others and the ones inside them, and all tunnels with on demand off). It is now tried again at once when the network changes and otherwise after 5 seconds, growing to once a minute. Its apps stay blocked until it is up.
- **Android/Windows: DNS over TCP is filtered too.** Queries over TCP to The Shunt's DNS address took the app's route but skipped the DNS filter, the block of known DoH names and the domain rules. They are now handled like those over UDP, including the retry with the next DNS server.
- **Android: apps with their own DNS server.** Apps that ask a built-in server such as 8.8.8.8 got past The Shunt's DNS and the DNS filter. From Pro on, each app can now be set to *Allow* (as before, the default), *Redirect* (The Shunt answers instead, with the app's route, the filter and the domain rules) or *Block* (no DNS at all) on the Apps tab; *Tunnels → Apps with their own DNS server* redirects all apps, with exceptions per app. Redirect and Block also refuse encrypted DNS on port 853 and to the addresses of the big public resolvers; DNS hidden in ordinary HTTPS is only caught for known providers. In the core: `dns_mode` and `app_dns`.
- **Android/Windows: panic had three gaps.** A connection that was still being made when panic came on stayed open; connections that come in through a tunnel (inbound ports) were not blocked at all; and an engine could not be started in panic mode, so a restart opened everything. All three are closed (start option `"panic": true` of the core).
- **Android: PANIC holds until you lift it with the phone's PIN.** Panic is now stored on the phone: it survives "Restart", a crash, an app update and a reboot, and an engine that starts meanwhile blocks from its first packet. Switching it on works at once from everywhere, also on a locked phone and with the VPN off (it then starts blocked); a second tap no longer lifts it. Lifting it always asks for the phone's PIN, pattern or password, not for a fingerprint (Android 10 may offer one). While it is on, the VPN switch, the VPN tile and the notification do not open the network either, and a VPN that Android disconnected comes back. If nothing can be blocked (VPN not allowed), the app, the tile and the widget say so instead of showing "active". What an app cannot prevent is in `docs/ANDROID.md`.
- **Android: home screen widget "PANIC".** One big button, 1×1 and resizable, with the states ready, VPN off, blocked and NOT blocked; add it under View → Panic. "Tap twice" against accidents is a setting, off by default.
- **Android: PANIC can also lock the screen** (View → Panic, off by default). Android then asks for the PIN, pattern or password instead of the fingerprint. The Shunt becomes a device admin app for it, with only the right to lock the screen, and can be uninstalled only after that is switched off again. Not in the Google Play version and not in a work profile.
- **Android: a crash no longer opens the phone.** When the app's process died, its VPN interface went with it: without Android's "Block connections without VPN" everything went out directly until the VPN was back, 30 to 58 seconds later in the lab (Android 15 emulator, 10 of 10 runs). Android's own restart did not work, because Android's VPN code drops the service before the death is noticed. A small second process (`:guard`, 7 to 12 MB, no work while the VPN runs) now keeps the interface up, so everything stays blocked, and starts the VPN again at once: it ran after 0.4 to 1.5 seconds (once 4.7), with no lookup and no connection past the VPN in 22 kills. If both processes die at the same moment, the phone is open as before until Android starts the guard again (2 to 17 seconds in 3 runs); the watchdog job stays as the last resort.
- **Android: no endless crash loop.** After four crashes in a row, each within a minute of the start, the core is not started any more: everything stays blocked, with the reason in the notification and "Try again".
- **Android: "Restart" keeps the VPN interface.** The new interface used to replace the old one while it was still up, but Android switches the routes with a gap of a few milliseconds: in 4 of 10 restarts single lookups and connections went out directly. Now 0 of 10.
- **Android: "Stop" in the notification needs an unlocked phone.** Before, anyone could switch the protection off from the lock screen.
- **Android/Windows: a changed route applies to open connections.** When an app's route, the default route or a rule changed while the VPN ran, connections that were already open kept going the old way, even when the new route was *Block* or a tunnel. Now every connection whose route changed is cut (the app connects again on the new route); all others keep running.
- **Android: devices at home through a tunnel.** On the Ports tab, address ranges (optionally only some ports or apps) get a route of their own, for example 192.168.178.0/24 through the tunnel to your home while you are on mobile data. Blocked apps stay blocked; panic, the pass and *Everything through Tor* go first. The app points out ranges the tunnel does not carry and rules that overlap. In the core: `keep_block` for `rules` (without it rules work as before).
- **Android: a tunnel that is not needed at home pauses there.** Per WireGuard tunnel, *Not needed at home* with the home address of its server: in a Wi-Fi where that server answers there, only this tunnel's traffic goes direct, and it is back in use as soon as the phone leaves. Only the server's answer counts, not the name of the Wi-Fi; it works with the app closed and needs no location permission. *Test now* says whether the server answers here and how fast. The app asks briefly in every Wi-Fi with a fitting address range; a hostile one that passes the question on to the real server within 30 ms would be taken for home. OpenVPN tunnels cannot pause. In the core: `pause`.

## v0.8.1-rc2

Pre-release. Since v0.8.1-rc1:

- **DNS filter: an edited local list (`file:`) is used at once.** `shunt reload` reads local list files again (it kept the old names), and "Update lists" / the new `shunt filter refresh` read and apply them right away instead of after every other list has downloaded.
- **DNS filter: a list in a home folder is refused with a hint.** The "Add lists" field dropped `~/…` paths without a word, and shuntd (ProtectHome) cannot read `/home` anyway. It now says to copy the file to `/etc/shunt/`, keeps the path in the field, and the list status names the reason too.
- DNS page, "Recently blocked": the list is shown by a short name (`owner:file`, full URL as tooltip), the details sit under the name and the Allow button stays inside the card.
- **DNS filter: lists sorted by what they are for.** `dnslists/defaults.toml` gives every list a group (ads and tracking, malware and phishing, scams/fake shops/spam/domain squatting, device and vendor telemetry, adult content/gambling/youth protection, other) and is kept sorted by group, level and name (a test checks it); `docs/DNS-LISTS.md` shows the group. The desktop DNS filter tab and the Android app use the same six groups instead of sorting by source (HaGeZi, RPiList). The levels keep exactly the same lists.
- **DNS filter tab (desktop):** The Shunt's own lists `shunt-extra` and `superadblocktest` show under their short names in "Ads and tracking" (they were bare URLs under "Other"); `hagezi:tif` (HaGeZi's full threat feed) is offered. List sizes updated; on Android `malware` (now about 20 MB) asks before it is switched on, like the other big lists.
- **DNS filter: groups fold and switch as a whole (desktop and Android).** Each group has a heading with an arrow (folds it; remembered, Ads and Malware start unfolded) and the number of its lists. On the desktop the heading has one box per level that switches all lists of the group at that level (a level still includes the ones below it); on Android one box switches the whole group. The box shows a dash when only some lists are on; single lists stay switchable one by one. Lists you added yourself (URLs) get a group "Own lists" of their own. Domain squatting moved to the scam group, Streaming to Other.
- **DNS filter tab (desktop): how many different names a level blocks.** The lists overlap, so their sizes added up overstate it. The Statistics card now shows one line per level in use, e.g. "1,963,110 different names in 'normal', from 2,296,604 entries" (the default lists on Linux, December 2026; "low" 1.32 million from 1.52 million, "paranoid" 12.2 million from 12.9 million). The daemon counts this in the background whenever the lists change, without extra memory; the status has it as `dns_filter.levels` (Linux and Windows).
- **DNS filter levels reviewed:** cookie consent services move from `shunt-extra` (normal, Android default) to the new own list `shunt-strict` (paranoid, opt-in on Android): blocking them removes the banner but can leave sites empty that wait for consent. New in "normal": Frogeye first-party trackers (trackers hidden under a site's own subdomain, CNAME cloaking; MIT). New in "paranoid": OISD big (GPL-3.0). Moved to "paranoid": spam.mails (blocked whole mail and short-link services, breaking links in real mail), Fake-Science (judges content) and SupportingRussia (political, was even in "low"). Only the defaults change; levels you set yourself stay as they are.
- **Leak test: IPv6.** Every route is also probed for its public IPv6 (api6.ipify.org, a name with only an AAAA record): a tunnel that shows the direct route's IPv6 is a LEAK, the block route must not get out over IPv6 either. Shown as "public IPv6" in the window, the app and `shunt leaktest`. Android/Windows now resolve names with only an AAAA record in the probe.
- **Leak test: whose DNS resolver.** A tunnel whose resolver sits in the network of the direct connection (next to its public IP or its non-public-DNS resolver: your internet provider) gets a WARN; a passing route says whether the tunnel provider's own resolver answered, or Google / Cloudflare.
- **Ports: "from the internet" only with a public address.** With incoming protection "open" every 0.0.0.0 port counted as reachable from the internet, also behind NAT (35 instead of 0 on a home desktop), and an IPv4 socket counted as public as soon as there was a global IPv6. Now only a public address of the socket's own family counts (a dual-stack `::` socket takes IPv4 too); an unblocked port behind NAT is marked "port forwarding": reachable only if the router forwards it.
- **Ports: programs started by a Flatpak app show their own name.** Steam launched from a Flatpak launcher (flatpak-spawn --host) runs in the cgroup of `flatpak-session-helper` and its ports were listed under that name; now the program's name is shown (steam), the helper processes are left out.
- **Update hint:** after an update the window shows only "this window still runs …", no longer also the installer's "Installed. Restart…" line.

## v0.8.1-rc1

Pre-release. Since v0.8.0:

- **DNS filter:** The Shunt's own list `dnslists/shunt-extra.txt` for names the big lists miss (Apple telemetry `xp.apple.com`, cookie consent services OneTrust/Cookiebot/TrustArc/Sourcepoint/Usercentrics, Google video ad insertion `dai.google.com`). On in "normal" on all systems and in the Android default set.
- **DNS filter:** new list `superadblocktest` – the hosts https://superadblocktest.com/ tests (the site has no list of its own), rebuilt weekly by a workflow that opens a pull request when the hosts change. Plain names (no subdomains). Paranoid level on the desktop, opt-in on Android; it breaks YouTube playback, Instagram and VK.
- **Tor:** Android ships tor 0.4.9.17 (tor-android from the Guardian Project, was 0.4.9.14; AAR signature checked), Windows the Tor Expert Bundle 16.0.3 (was 16.0.1). Linux keeps using the distribution's `tor` package.
- **Build: a pinned Windows Tor bundle failed to verify once a newer one was out.** dist.torproject.org keeps only the newest release; `tor-bundle.sh verify` (run by the Windows build and the weekly tor-watch) and the GeoIP download in `android/fetch-tor.sh` now fall back to archive.torproject.org like the bundle download already did.
- **Linux update button:** when The Shunt is installed as a package (dpkg), the app no longer offers "Install update" (the installer refuses it and the update failed). It shows the command that downloads the release's .deb files and installs them with `apt` instead.
- **Update errors in the user's language:** the installer prints `FEHLER:` on a German system; the app only knew `ERROR:` and showed "the installer stopped without finishing" instead of the real reason. Both are read now.

## v0.8.0

The first release of the 0.8 line; the release candidates below (rc51 to rc55) were pre-releases.

Highlights of the line:

- **Mullvad module on Linux, Windows and Android:** log in with the account number (several accounts), pick a country, city or one server, switch the exit of a tunnel in place, build chains of 2 to 4 hops through different countries and providers, log out (the device is removed at Mullvad). `docs/MULLVAD.md`.
- **Android:** the Pro DNS filter takes your own lists, shows the last blocked names with an "Allow" button and has a never-block list; appearance and privacy moved to the View tab; the VPN comes back by itself after a crash (Android 10 to 13) and the window no longer polls while it is off screen.
- **Windows:** decoys and bans through WFP (defense), the kill switch and the NCSI boot hold, counters for direct and local-network traffic, the data folder made safe against a local user.
- **All systems:** warnings about your own settings can be hidden for a day, a week or for good (never anything "bad"); tunnels can be switched off or put to sleep for 1 to 24 h; a batch of fixes from an external security review (see rc51).

Since v0.8.0-rc55:

- **Mullvad module on Windows:** Configure > Add a tunnel > Mullvad, the same as on the Linux desktop: log in (several accounts), pick country, city or one server, switch the exit of a tunnel in place, build a chain of 2 to 4 hops through different countries and providers, delete the chain, log out (the device is removed at Mullvad). The service does the network calls; account number and key are kept in `tunnels\mullvad-store.json` (SYSTEM and Administrators only). A chain, its removal and a logout change `shunt.toml` once, so the service restarts once, not once per hop. Details: `docs/MULLVAD.md`.
- **Windows: tunnels silent for about 90 s after the adapter was restarted.** The MAC disguise (`mac = "random"`) restarts the cable adapter at every service start, and a cable pulled or a driver reset does the same. The interface keeps its index, so `watchUplink` saw no change and the WireGuard sockets stayed bound to the dead state; every tunnel (not only Mullvad) was silent until the "no answers" watchdog reconnected it (measured 114 s with a restart of the adapter, no web page, no DNS). The disguise now asks for a rebind when it restarted an adapter, and the uplink poll also rebinds after an offline gap, both once the uplink is back (`winsplit.RebindGate`). Test `TestRebindGate`; lab: restart the adapter with a tunnel as default route and time the way back.
- **Windows: "no internet" in the tray for the whole session after a reboot.** The NCSI boot hold (rc52: `NoActiveProbe=1` at shutdown, taken back when the service runs) was taken back in the registry, but Windows' connectivity check (NlaSvc) reads that policy once when its host process loads and keeps it: after every boot with the hold, the tunnel adapter stayed at `NoTraffic`/`LocalNetwork` and the globe showed no internet until the next boot, although all traffic worked (lab: no `ActiveHttpProbeSucceeded` for the whole session; with the service stopped by hand before the reboot, `Internet` after 11 s). When the service takes back a hold it now restarts the check once every WireGuard tunnel that is up has had its handshake (at most 90 s; the check goes through them and does not try again by itself when it ran too early): it stops the `svchost` that hosts NlaSvc and starts netprofm and NlaSvc again, only if nothing but those two lives in that process and the process is `svchost.exe` (`winsplit.NCSIRestart`, `NCSIHeld`, `TunnelsReady`). Tests `TestOnlyNCSIServices`, `TestTunnelsReady`; lab: reboot with the service running, the adapter must reach `Internet` by itself.
- **Windows, Mullvad logout: the device stayed at Mullvad.** Deleting the tunnels restarts the service, and that cut the connection of the very call that removes the device ("connection closed by remote host" on the token request); the login was then deleted here (key and number gone) while the device kept one of the 5 places at Mullvad. After a change of tunnels the removal is now tried up to 5 times, 5 s apart; the warning in the log now says to remove the device on mullvad.net if it still fails. Test `TestMullvadLogoutRetriesAfterRestart`.
- **Docs, Windows:** Smart App Control (Windows 11) blocks the unsigned window app (and the installer) without a "run anyway"; `docs/WINDOWS.md` and the README now say so, how to check the state and what helps.
- **Android, Mullvad: "connects through <tunnel> (multi-hop)" in every level.** The choice of a tunnel to run the Mullvad exit (or chain) through was hidden in the Simple level (`tunnel.multihop` is Pro), while the desktop window shows it at every level; on a fresh install (Simple) it looked as if Android could not do it. It shows now whenever a WireGuard tunnel exists to go through (OpenVPN and Tor tunnels cannot carry one).

## v0.8.0-rc55

- **Windows follows in the next release candidate** (rc55a or similar): the Mullvad module and the Pro DNS filter additions below are in the Linux desktop app and on Android in this one.

- **Android DNS filter (Pro):** your own filter lists by https address (checked after the download: an error page or a wrong format is refused; the format is explained on the tab), the last 10 blocked names with an "Allow" button each, and a "Never block" list (one site, or a whole pasted list; names with their subdomains, "@@||name^" exceptions understood). The Go core got `allow` and `allow_lists` for it. Appearance (light/dark/system) and the privacy card moved from the Status tab to the View tab.

- **Mullvad module on Android:** Tunnels tab > Mullvad, the same as on the desktop: log in (several accounts, each sealed in the key store), pick country, city or one server, switch the exit of a tunnel in place, build and delete chains (2-4 hops, other country and hosting provider per hop, MTU per hop), log out (removes the device at Mullvad). The network calls are made by the app (Android DNS, outside its own VPN), the logic is the Go core's. The first-start text and the privacy pages now name api.mullvad.net (only when the module is used).

- **Mullvad module (Linux desktop):** Configure > Add a tunnel > Mullvad. Log in with the account number; Shunt registers its own WireGuard key as a device (Mullvad allows 5) and keeps key and number in a root-only file (`mullvad.json`, mode 600, never sent to the page). Then pick a country, a city or one server: Shunt makes an ordinary WireGuard tunnel from Mullvad's public relay list. Choosing another exit for the same tunnel swaps the server in place (rules and routes stay); several Mullvad tunnels can use different exits at once, and "connects through tunnel X" gives a second hop. Logging out removes the Mullvad tunnels and the device at Mullvad (tunnels that rules still use block it). Several accounts can be logged in at once (one name each; the old single login is taken over as "main"); every Mullvad tunnel picks its account, so each hop of a chain can use another one. A tunnel that runs through others gets a smaller MTU automatically (1340 for one hop below, then 1280). Logging out an account takes its tunnels with it, outermost hop first. **Chain builder:** "Build chain" makes 2-4 Mullvad tunnels one behind the other (NAME1 entry … NAMEn exit), each hop in another country and, where the relay list allows, at another hosting provider; accounts are used in turn; a failed hop removes the ones made. "Delete chain" removes all hops (last first). Tray: the first icon is the real state (COSMIC kept a stale red placeholder). API: `POST /v1/mullvad/chain`, `POST /v1/mullvad/chain/delete`, `GET /v1/mullvad`, `GET /v1/mullvad/relays`, `POST /v1/mullvad/{login,connect,logout}`.

## v0.8.0-rc54

- **Android 10-13: the VPN comes back by itself after the app crashed.** The watchdog job started the VPN service with `startService`, which Android forbids from the background (it worked on Android 14 and 15 by chance). It now uses `startForegroundService`; the VPN permission allows that from the background.
- **Android battery: the window no longer polls while it is off screen.** The status screen asked the core every second (and other tabs every 2-15 s) even with the screen off or the app in the background, for as long as the app was not swiped away. The polling loops now run only while the window is on screen. Measured in the emulator, screen off, two tunnels: CPU time of the app per 2 minutes 3.4-4.2 s before, 0.15-0.4 s after.

## v0.8.0-rc53

- **Drop-downs closed by themselves (window and web UI):** the page rebuilt its banners and tunnel cards every 2 s and replaced an open "Hide…" or "Sleep …" list. The status now refreshes every 10 s, and the page waits (at most 30 s) while such a list has focus.
- **Hide warnings, strict check:** a note about a provider's OpenVPN file (`ovpn.*`) that the strict check raised to "bad" can be hidden as before. Other "bad" findings stay unhideable.

## v0.8.0-rc52

- **Direct and local-network connections cut after sending (Windows, Android):** the counter wrapper added with the way counters hid the half-close, so a direct connection was closed as soon as the client had finished sending and the reply never arrived. The half-close is now passed through.
- **Direct and local-network traffic on Linux:** the daemon counts traffic outside the tunnels (to the internet and to the local network) in an nft table of its own (`shunt_ways`) that only counts – no verdict, no mark, the main rules stay as they were – and shows it in the statistics like on Windows/Android. Not counted: forwarded traffic (VMs, gateway clients); Tor relay traffic shows as direct. Tests `TestRenderWaysOnlyCounts`, `TestParseWays`, `TestWaysNetns`, `TestCountWays`.
- Tunnels: switch on/off per tunnel (stays after a restart) and "sleep" for 1-24 h (memory only, wakes by itself) in the window, the web UI, the Linux tray and `shunt tunnel on|off|sleep NAME [TIME]`. Apps with a rule on that tunnel stay blocked, never direct. Windows service: not yet (needs a restart route in winsvc/manager.go).
- Window and tray polish: the direct and local-network tiles show down and up on two lines, the German "asleep" label fits the tunnel card, the tray line "connected (handshake ...)" is translated, the tray offers the same sleep times as the window (15 min, 1, 4, 12 h) and a sleeping tunnel gets a moon instead of a check mark.

- **Windows defense, decoys and bans:** the service now runs decoys on the uplink (IPv4, ports other programs hold are skipped, not on safe networks) and blocks attacking sources through WFP filters at the inbound transport layer, in a dynamic session that the filter engine removes when the service ends (also after a crash). Gateway, DNS server, tunnel endpoints, loopback, DHCP and IPv6 neighbour discovery are never blocked; without a known gateway nothing is blocked; a ban the engine refuses is dropped and logged. Switching the defense off, unban-all and the service stop lift every ban. `POST /v1/defense/ban` blocks for real (manage right). The inbound filters let the decoy ports in to the service only. Tests in `wfp/ban_rules_test.go`, `windefense/ban_test.go`, `winsvc` (`TestDefenseBanRoute`, `TestInboundFor`). Not yet tested on a real Windows machine.
- **Hide warnings (all systems):** a note about your own settings can be hidden for 1 day, 1 week or for good, per warning and per rule, tunnel or network ("Strict check: rule … sends traffic direct" for an app that goes past the tunnel on purpose no longer shows every day). Only notes can be hidden (`check.Hideable`: direct rules, plain DNS of a direct rule, a direct default route, Wi-Fi-name-only profiles, gateway groups, disguise/quiet/inbound off, the login page check, redundant list entries, OpenVPN file hints except a broken cipher; on Android also "All other apps are blocked"); never anything "bad" (also when the strict check raises a note), never a state of the moment (tunnel down, DNS failing, login page, clock, pass, panic, Tor emergency) and never a leak path (DNS off, DoH, kill switch, boot lockdown, nsswitch, start guard). Hidden warnings stay listed: window and web UI "n warnings hidden" with "Show again", a tray line, `shunt warnings`, `shunt status`/`shunt check`, and the Android Status tab. The list is local only (`ignored.json` in the state directory or next to the config, `ProgramData\Shunt\ignored.json` on Windows, the app's `settings.json` on Android, never in the core's config), mode 0600, never sent. API: `POST /v1/warnings/ignore {key, for}` (manage permission), `DELETE /v1/warnings/ignore?key=`, `GET /v1/warnings/ignored`; the status carries `key` on hideable findings and notices, `ignored` and `hidden`. Windows has no config check in its status yet, so there is little to hide there for now. Tests `TestHideKey`, `TestIgnoreExpires`, `TestIgnoreRefusesAndKeepsBad`, `TestIgnorePersists`, `TestIgnoreDamagedFile`, `TestParseFor`, `TestHideableSameOnAndroid`, `TestHideWarningRoutes`, `TestIgnoreRoutesWindows`, `TestCompute`, `HiddenWarningsTest` (Android, not run here).

## v0.8.0-rc51

Versions between v0.7.1-rc24 and v0.8.0-rc51 were internal test builds and were not published on GitHub.

- **Menu entries through another tunnel asked for the admin password on every start (Linux):** with a tunnel as default route, a menu entry "through tunnel X" (`shunt run --via tunnel:X`) counted as leaving the route and needed polkit each time. Moving from the default route (a program not placed anywhere) into another tunnel now needs no password: the traffic stays in a tunnel with its kill switch. Still with password: into `direct` or a link, out of a group or the app firewall, anything with Tor, and while tor-all is on. Tests `TestInDefaultRoute`, `TestTunnelHop`.
- **Menu entries dead after switching from install.sh to the package (Linux):** menu, panel and autostart entries of an install.sh setup call `/usr/local/bin/shunt` by full path; the package moves those files aside, so nothing started from the menu any more. postinst now links the old paths to `/usr/bin` (also on machines moved aside before), postrm removes the links.
- **DNS lists, DomainSquatting3 and DomainSquatting4 removed:** both files are empty upstream since 2026-11-06, so shuntd logged `no usable entries` every 15 minutes and the tiles showed nothing. They are gone from the catalog (desktop, Android, `dnslists/defaults.toml`, docs); a config that still names them loads as before and the names are skipped. A list that fails with the same error again is no longer logged again. Test `TestRetiredListsSkipped`.
- **Networks without `default_route`:** a `[[network]]` that only sets `mac`, `quiet` or `inbound` made shuntd refuse the config (`invalid route ""`) and, after three failed starts, fall back to the old one. Without `default_route` the network now keeps `[daemon] default_route`. Test `TestNetworkWithoutDefaultRoute`.
- **Disguise, trusted network found by its gateway MAC (Linux):** a `[[network]]` with `gateway_mac` and `mac = "permanent"` never got the real MAC. Such a network is only recognised after connecting (with the random MAC); shuntd set the profile to the real MAC "from the next connection", but set it back to random as soon as the profile disconnected, so every connection ran random: new address from the router, and quiet mode / no LAN devices at home when the profile was trusted only by the MAC. When the network is recognised and the device still runs with a locally administered address, shuntd now connects the profile again once (at most once per 2 minutes per profile, no loop when the network comes and goes); the real MAC is only sent after the gateway MAC matched. A Wi-Fi `[[network]]` matched by name alone (no `gateway_mac`) still gets the real MAC before it connects. Tests `TestTrustedNetworkReconnectsOnceWithRealMAC`, `TestUnknownNetworkKeepsRandomMAC`, `TestTrustedNetworkReconnectDoesNotLoop`, `TestReconnectOnceAgainLater`, `TestLocalMAC`.
- **Android, unknown connection owner:** when Android could not name the app behind a connection (`getConnectionOwnerUid` failed or answered no UID, for example right after the connection was opened), the core took the default route without a word, so an app with a tunnel rule could go out direct when the default was direct. The core now asks up to three times, 20 ms apart, on the connection's own goroutine (the UDP lookup no longer runs on the TUN reader), and logs misses as counts only, at most once a minute. A connection whose owner stays unknown still gets the default route in Simple and Pro; Max Security drops it (new core option `owner_unknown: "drop"`, set by the app in that level). Tests `TestOwnerRetryAndUnknown`, `TestOwnerLookupLog`, `LevelsTest.ownerUnknown`.
- **Windows, WFP exit guard (external report M-04):** SOCKS exit addresses and tor.exe's SOCKS port are now guarded in WFP, in a sublayer of their own: only the service may accept on its exit addresses and only tor.exe on its SOCKS port, both running as the service's account; an exit address another program holds cannot be reached at all. Before, shuntd-win only refused and logged a taken address. Not persistent: a crash leaves it in place, a clean stop or reboot lifts it. Tests `TestExitFiltersOwnedAndTaken`, `TestExitFiltersSkipAndBound`.
- **SOCKS exits, who may use them (external report M-06, Linux):** TCP CONNECT to a tunnel's SOCKS exit was open to every local program, so a program the app firewall holds (loopback stays open for it) or one whose rule blocks it could get out through the exit's tunnel instead. The guard table `shunt_torguard` now rejects such programs (all of `apps/ask` and every group whose catch-all rule is `block`). New per tunnel: `socks_users = ["alice", "1001"]` lets only those users' programs connect; a name that does not resolve is left out, never ignored. Without `socks_users` the exit stays open to all programs as before. If the guard cannot be set the exits are stopped. Windows does not restrict yet. Tests `TestExitDeny`, `TestRenderGuardExits`, `TestExitUsers`, `TestSocksUsers`, `TestGuardNetns`.
- **SOCKS exits, one UDP sender (external report M-06):** a UDP association took the last sender's address as its client, so another local program could take over an association. It now belongs to the announced port, or to the first sender. Test `TestUDPAssociateOneSender`.
- **Loopback ports while shuntd is stopped and at boot (Linux, rest of external report L-02/M-04):** the guard only lived while shuntd ran; after a stop the tunnels' DNS and the Tor routes' TCP were still redirected to its closed listener ports, where another program could bind and read them. shuntd now leaves a guard on shutdown (DNS listener ports rejected, Tor proxy ports and SOCKS exits dropped), and `shuntd lockdown` closes the configured SOCKS exits at boot whatever `boot_lockdown` says (loopback only, nothing goes offline). The first reload replaces it, `shuntd cleanup` removes it; direct DNS keeps working. Tests `TestStoppedGuard`, `TestShutdownSetsStoppedGuard`, `TestRenderGuardStopped`, `TestBootGuard`, `TestGuardNetns`.
- **`shunt socks`, taken exit (external report M-04):** an exit whose address another program holds was printed as "up" when its tunnel was up. Status now carries `socks_state` (listening, taken, failed); the CLI prints "BLOCKED: another program holds this address", the window shows "SOCKS blocked". Tests `TestSocksListShowsTakenExit`, `TestManagerReportsTakenAddress`.
- **Installer, release installer (external report L-01):** when the signed SHA256SUMS of a release named no `install.sh`, the installer took the tag's file from raw.githubusercontent.com unchecked. No current release reaches that path; it now stops with a clear message instead. Installer test `test/installer/release-files.sh`.
- **DNS, `dns.direct = "system"` and systemd-resolved (external report L-13, warning):** direct queries go to resolved's upstreams in plain UDP (the stub would loop back into the proxy), past resolved's DNS-over-TLS and DNSSEC. Unchanged, but shuntd now logs a warning naming those settings when they are on, with the way out (a DoT/DoH upstream for `dns.direct`). Test `TestResolvedProtections`.
- **Windows, firewall policy (external report L-07):** the kill switch reset the Windows Firewall outbound policy to "allow" on every enable and disable, undoing a stricter policy the user had set. The policy is now set back only when a rule of the old Windows Firewall kill switch (before 0.7.1) is still there, once per run. Tests `TestLegacyCleanupKeepsUserPolicy`, `TestLegacyCleanupResetsOldKillSwitch`.
- **OpenVPN configs (external report H-01):** the `.ovpn` check could be passed with a byte order mark before a line or a close tag with text after it, which openvpn itself reads differently; a `plugin` line could get through and run as root. Files are now read the way openvpn reads them (close tag as prefix, byte order mark removed on every line, directive names only `[a-z0-9-]`), also on Android. Test `TestParserParityWithOpenVPN`.
- **install.sh, source folder (external report H-02):** the installer could take the current directory as its source, so `curl … | sudo bash` started in a folder prepared by another user installed that user's files. A checkout is now used only for a real script file whose folder belongs to root or the sudo user and is not writable by group or others. Installer test `test/installer/src-dir.sh`.
- **Start guard, exe: rules (external report H-03):** the eBPF start guard gave a program the open route of an `exe:` rule by its name alone, so a local user's program of the same name got that route. Such rules are never marked by name now; the watcher checks the path. Blocking by name stays (fail closed). Test `TestStartGuardExeNotMarkedByName`.
- **Windows, data folder (external report H-04):** a local user could make `ProgramData\Shunt` before install or service start, stay its owner and slip in a config. The folder is now made with owner Administrators and a protected DACL (SYSTEM, Administrators); a folder someone else owns is moved aside (`Shunt.untrusted-<time>`) and not read. Checked in the Windows lab VM.
- **App firewall, never-ask exception (external report M-01):** desktop components were never asked about by their process name alone, which any program can set for itself. The exception now also needs a program file in a system directory. Test `TestNeverAskNeedsSystemFile`. The start race stays a known limit (SECURITY.md).
- **dhcphost, D-Bus sender (external report M-05):** any program on the system bus could send signals that looked like NetworkManager's and make the gateway mode drop a device. Only signals from NetworkManager's current bus name count now. Test `TestSignalOnlyFromNetworkManager`.
- **Windows, kill switch permits (external report M-07):** the service and tor.exe were let past the kill switch by program path alone; a user who started a copy of tor.exe from that path got through too. The persistent permits now also require the SYSTEM account. Checked in the Windows lab VM (permitted case).
- **Windows update (external report M-08):** the downloaded setup could be swapped between the hash check and its start. It is now locked against writing and deleting after the check, hashed again through that handle and kept locked until it starts.
- **DNS filter, list entries (external report L-05):** a list had no limit on the number of names. A list now holds at most 20 million names (about 160 MB); beyond that it is cut and the log says so loudly. Test `TestListEntryCap`.
- **Windows, shared address (external report L-08):** two programs on one UDP/TCP address and port (`SO_REUSEADDR`) gave the connection to one of them by chance. The owner is now unknown in that case and the default route applies. Test `TestFindAmbiguous`.
- **Android, update receiver (external report L-10, github flavor):** on Android 10 to 12 another app could send the update result to the app's receiver. The receiver now has a random action per installation, takes only its own session and starts only the system installer.
- **Repository (external report L-11):** a built `shunt` binary (with a build path in it) and `ui.pid` were in the repository. Both are removed from the index and ignored.
- **SOCKS exits, taken address (external report M-04):** a tunnel's SOCKS exit (`socks = "127.0.0.1:1080"`) whose address another program had bound first was only skipped with a warning; programs set up for the exit then talked to that program in plain text, outside the tunnel. Such an address is now reported loudly and, on Linux, all TCP to it is dropped in the guard table `shunt_torguard` (as for taken Tor proxy ports); a free address is bound on the next reload. Windows: see the WFP exit guard above. Tests `TestManagerReportsTakenAddress`, `TestGuardScriptSocks`.
- **Android/Windows, domain rules (external report M-02):** the core capped only how long it kept an answered address for a domain rule (2 h at most); the app got the upstream TTL (for example 24 h) and could keep using the address after the entry was gone, its traffic then took the default route. Every answer record given to the app is now capped to 2 h minus the grace time, like the desktop. Test `TestDomainRuleClientTTLCapped`.
- **Android, settings per Wi-Fi:** from Pro on, the Apps tab has *Known Wi-Fi networks*: a Wi-Fi can get its own default route and its own DNS filter lists (or none there), and in Max Security its own defense class (unclear/unsafe/safe). Only a hash of the Wi-Fi name is stored and passed to the core, never the name. Reading the name needs the location permission, asked only when you tap *Set up this Wi-Fi*; without it, or on any other Wi-Fi, the Wi-Fi row applies as before (old settings keep working). Simple is unchanged and stays the default. Tests in `DefenseTest`.
- **Windows, kill switch at boot after a hard power-off:** the boot-time copies of the kill switch and quiet filters were live, but missing from Windows' boot-time policy after every service start: the filtering engine leaves a boot-time filter out of it when its key is deleted and added again in one transaction, which is what each refresh did. After a hard power-off (no clean shutdown) the next boot therefore ran without them and the NCSI probe went out in plain text (lab WD05). The copies now alternate between two key sets, so a refresh never reuses a key. Lab: boot-time policy holds all copies after start and restart, WD05, D07, D05, WD06 clean. Tests `TestBootGenAlternates`, `TestFilterKeysDisjoint`.
- **DNS, proxy ports only for redirected queries (Linux):** a program could send its queries to a route's DNS proxy listener itself (`127.0.0.1:53530` and the following ports) instead of port 53; unredirected, it was answered for that listener's route, so an app that belongs in a tunnel could resolve through the direct upstream (and its filter level). Now only queries redirected by the ruleset and shuntd's own reach the listeners, others are rejected at once (UDP and TCP, all routes, filter levels and the login browser). Test `TestDNSListenerGuard`.
- **Windows, connectivity check at boot:** after a shutdown and a cold start Windows' NCSI check (DNS `www.msftconnecttest.com`, `GET /connecttest.txt`) went out in plain text about 1 s after DHCP, before the filtering engine enforced the kill switch (lab D07/WD05, WFP audit). With the kill switch on, the service now sets the NCSI policy `NoActiveProbe` at shutdown and takes it back once it runs again (earlier value saved, a foreign policy left alone; uninstall and `killswitch-off` take it back). Test `TestNCSIBootHold`.
- **Defense, decoy identity per network:** the lock credentials of the bait files and the ssh decoy's host key were fixed per installation, so a device could be recognised in two networks by its `/.env` or host key. Both are now derived per network (HKDF from an installation secret and the network key); the same network keeps them across restarts, nothing is stored per network, the old fixed files are removed. Tests `TestDecoyIdentityPerNetwork`, `TestManagerSwitchesDecoyIdentity`.
- **F-Droid repo build (external report M-09):** `build-repo.sh` put the repo keystore and its password (`config.yml`) into the output folder and removed them only at the end, so a failed `fdroid update` left them in a folder that may be published. The build now runs in a private work directory (`mktemp -d`, umask 077) that is removed on every exit; the output gets only `repo/` and `metadata/`. Test `TestBuildRepoKeepsKeyOutOfOutput`.
- **Daemon, login page (external report M-03):** while a Wi-Fi login page was detected, a process of any socket group could move itself from a route into any group that leads to the direct route without the manage right. The exception now holds only for the login browser's own group (`captive`). Test `TestPortalException`.
- **DNS, login port (external report L-04):** the DNS port of the Wi-Fi login browser took TCP queries from any local process without a blocklist check, because a TCP query has no readable packet mark. A query to that port without a readable mark is now filtered like the direct route; a marked (login browser) query is still not filtered. On a kernel without `SO_RCVMARK` this also covers the login browser's UDP queries. Test extended: `TestFilter`.
- **DNS, answers (external report L-03):** the answer of an upstream is now checked against the question (name, type, class, ID) before it is passed on or its addresses go into a set; a mismatch is a failed upstream. The ID sent upstream is random and not the client's (restored for the client). Test `TestUpstreamIDAndQuestionChecked`.
- **Debian package (external report L-12):** the postinst of a first install stopped and disabled `tor.service` even when the admin had tor set up before. A new preinst notes whether tor was already installed; only a tor that came with this package has its system service switched off. Test `TestPostinstLeavesExistingTorAlone`.
- **Tor control port (external report L-06):** a line with `PROGRESS=` and no value from the control port made the app panic (index out of range); a missing or bad value is now ignored. Test `TestParseProgress`.
- **DNS, domain sets (external report M-02):** an answer with a TTL over 2 h (for example 24 h) was given to the client unchanged while the set entry lived 2 h at most; the client then used its cache and the traffic took the default route. The TTL given to the client is now capped to the entry life minus the grace time. Test `TestEnsureTTLCappedToSetLife`.
- **DNS filter, list sizes:** a local list (`file:`) bigger than the limit was cut silently at 64 MiB, possibly in the middle of a name (found in the Windows run). Local lists may now have 256 MiB, downloads 128 MiB (lists take about 8 bytes per name in memory now); a bigger local file is cut at the last full line and said loudly (log warning, `truncated` in the list status and the window), a bigger download is refused as before. Test `TestLocalListTruncatedLoudly`.
- **Defense, brute force on real services:** many short connections of one source to a service that really runs here (sshd, a web login, a database; the open ports of the port monitor) are a new finding `brute_service`: medium from 10 in a minute, high from 60 (thresholds from lab run R02). It only counts, from the packet log the defense already reads; the service is never touched. Connections that stay open (browsers, Syncthing, SSH sessions) are not short and do not count. A medium finding blocks only with at least 20 proven handshakes (hydra keeps its connections open: lab R10 gave medium with 25), a high one with at least 10; blocking of login attempts must be on and the connection table shows at least 10 of its connections that finished a handshake (one is not enough: forged SYNs in the name of a device with one real connection must not get it blocked); bare SYNs never block. Ignored devices (also known and test), the never list, tunnel peers and replies to own connections never count. New lab test R10.
- **Defense, trust steps for own devices:** an entry of `defense.ignore` can now be **Known** (`level = "known"`: its events are shown and tagged, not written to the evidence log, never blocked automatically, count half for the alert level and raise it to 50 at most) or **Test** (`level = "test"`, `until`: the same without any alert level, for one hour, for example for your own port scan, at most 24 h after the config was loaded; then the source counts normally). Reputation hits still count and block. A range block (exposed networks, /24 or /64) is not made when the range holds an ignored, known or test device. The Defense tab has a picker for the step, shows "known"/"test" next to such events and a list editor for "Never block" (`defense.never`). A known or test source that uses the bait lock credentials or runs an `automated_chain` is shown only and never blocked (decision of the owner; test `TestTrustedSourceBaitAndChainShownNeverBlocked`).
- **Android, no tunnel keys left on disk for openvpn/Tor:** the OpenVPN config (with its inline keys) and Tor's torrc (with the bridge lines) now exist only while the program starts: they are overwritten and deleted as soon as openvpn connected to its management socket or Tor's control port answers, and also when the program ends or fails to start (before, `files/openvpn/<tunnel>/tunnel.ovpn` stayed in clear). Rests from a crash are wiped at process start, before every VPN start and after every stop; the folders of deleted tunnels are removed (Tor's guard state named the bridges). Tor's data folder of an existing tunnel stays (stable guards). Desktop paths unchanged. German texts for the key store messages (*locked*, *not saved*). Tests `TestConfigWipedAfterStart`, `TestConfigWipedWhenOpenVPNDies`, `TestCleanStale`, `TestCleanWorkDir`, `TestTorrcNotKept`, `StartFilesTest`.
- **Android, tunnel keys in the key store:** the secret part of every tunnel (WireGuard private and preshared keys, OpenVPN keys, user and password, Tor bridges) is stored sealed with an AES-256-GCM key held in the Android Keystore (StrongBox if present, else TEE) instead of in clear in `settings.json`. A file from an earlier version is moved on the first start (atomic replace, old bytes overwritten; on a key store error the old file is kept and the app runs on). A tunnel whose keys cannot be opened on this phone (files moved or restored) shows as *locked*: it never reaches the core, its routes block, and it stays as it is until you delete and import it again. A downgrade to an older version cannot read the new `settings.json`. See SECURITY.md, "Android: tunnel keys at rest" (OWASP MASVS-STORAGE-1, MASVS-CRYPTO-2).
- **Defense, alert level:** the gauge formerly called heat is now *Alert level* (German *Alarmstufe*) with the steps Quiet / Noticed / Elevated / Attack in the window, tray, Android and docs; API and config keep `heat`.
- **Defense, IPv6 host names (silent):** names from IPv6 mDNS/LLMNR announcements are read as well (own AF_PACKET filter, a device can only name itself, nothing is sent).
- **Window, save as:** the evidence archive and the network report open a native save dialog (zenity or kdialog on Linux, PowerShell on Windows, osascript on macOS); without one they go to the download folder as before.
- **Defense tab, new findings:** labels and sentences for `bait` ("Bait credentials used"), `automated_chain` ("Automated attack"), the HTTP decoy (bait file fetched, web login, path asked) and tool marks ("Tool: <name>"); the "Never block" field no longer cuts its hint on narrow windows.
- **Defense, tempo detection:** a scan, a handshake with a decoy and a login try from the same source within 20 s, with the login at most 3 s after the handshake, is a new finding `automated_chain` (high; thresholds from lab runs R01/R02). It blocks when blocking of login attempts is on. Ignored devices and replies to own connections never count.
- **Defense, tool marks:** the decoys name scripted tools from what they send anyway (User-Agent of nmap NSE, curl, wget, python-requests, headless Chromium, Playwright and more; SSH client versions such as paramiko or libssh; nmap's fixed service probes) as `tool=<name>` in the event detail. Such an event adds extra heat; a mark is never a reason to block on its own.
- **Defense, bait files and lock credentials:** with the fake login (`cowrie`) on, the HTTP decoy ports (80, 8080, 8000, 8888) show a fake login page and the bait files `/.env`, `/.git/config` and `/config.php.bak`. They carry lock credentials that are random per installation and kept only in `bait.json` in the defense folder (mode 0600); they open nothing. Whoever uses them at a fake login (SSH, telnet, web form, Basic/Bearer) gets a `bait` event with severity high and is blocked at once when blocking of login attempts is on. The secret is never logged; ignored devices cause nothing.
- **DNS filter, memory:** a loaded list keeps only a sorted array of 64-bit name hashes (with a small index) instead of a map of names: about 9 bytes per name instead of about 80–100. A paranoid setup with many lists (14 million names) needed 1.7 GB in `shuntd`, now about 130 MB; after loading, `shuntd` hands the freed parser memory back to the system at once (RSS 342 → 132 MB in the same test). Lookups stay about as fast (measured 141 → 183 ns per name), loading is faster. The entry count per list stays exact. A false hit needs two names with the same 63-bit hash (seed chosen per process).
- **Packages, Debian/Ubuntu:** installing the `.deb` on a machine that had used `install.sh` left the old version running: the old units in `/etc/systemd/system` win over the packaged ones and call `/usr/local/bin`, which also comes first in `PATH`. The package now moves such leftovers aside (suffix `.from-install-sh`, nothing is deleted) and says so; a unit you wrote yourself (not calling `/usr/local/bin/shunt…`) stays. And `install.sh` now stops when the package is installed (`sudo apt remove the-shunt the-shunt-desktop` first), so the two do not hide each other again.
- **Defense, host name of a source (silent):** the event list and the source detail show a name next to the address when the network told one: DHCP option 12 from DHCP requests and mDNS/LLMNR announcements, heard passively (new sensor `hostNames`, IPv4). Nothing is sent: no reverse lookup, no NetBIOS/mDNS question, no scan back. The name is the device's own claim, shown as plain text, cut to 63 printable characters, marked "Name given by the device, not verified", kept in memory only (512 entries, 24 h). A device can only name itself (the record's address must equal the packet source). Evidence export: `source_names.json` for the sources in the export, left out when anonymised; the chained log lines never change.
- **Defense, own devices no longer alarm:** (1) new list `defense.ignore` (Defense tab, "Ignored devices"): address or CIDR, a name and optional ports per entry. Such a source causes no scan, brute-force or decoy event, no heat and no block; bad-list hits stay visible; "Always allow" still works. Checked and limited (64 entries, 16 ports each, no range wider than /8 or /32). (2) Answers to connections this machine opened (TCP with ACK or RST) never count as scan or brute force, and in the first 30 s after shuntd starts these findings are only observed. (3) VPN peers are not trusted automatically; they only count when you enter them. Fixes the false "brute force" from a peer looking for a service that is off here and the false "port scan" from a server right after a restart.
- **Window, evidence export:** the button did nothing visible in the desktop window: WebKit there cannot take a browser download, so the archive stayed in the daemon's folder (root only) and only a short message showed. The app now writes the archive itself into your download folder (never over an earlier file, mode 0600), opens the folder in the file manager and keeps a box on screen with the full path.
- **Network classes:** three grades instead of Public / Trusted / Managed: **Unclear** (`unknown`, the default for a new network: find out, decoys, sensors and probes on), **Unsafe** (`unsafe`, for a cafe or hotel: like unclear, and the blocks for scans, brute force, bad lists and DNS rebind are on while you are there; `defense.unsafe_block = false` turns that off) and **Safe** (`safe`: no decoys, quiet warnings, lower heat). Old values are read and mapped (`public` -> unknown, `trusted` and `managed` -> safe), also in saved reports and in the Android settings. The Defense tab shows the class and has a list to change it for the network you are in (a network profile is made when there is none); the profile editor has the same choice. Table of the presets in docs/DEFENSE.md. Android: new identifiers and the migration; not built or run on a device.
- **Evidence export, per network:** the export window first asks which network to export and lists what the package will hold (lines, source addresses, other lines as hashes only, capture, program details); only the chosen network's lines go in, so other places stay private. New option "make my own device details anonymous" (no packet capture, no program/system/build details in the manifest). The `net_enter` line carries a short network label (`net=`, the same 8 characters as in the network reports, no name). The service refuses an export without a network choice. See docs/DEFENSE.md.
- **Defense, block time:** a source that is blocked again waits longer: first block `ban_seconds` (1 h), second `ban_seconds_2` (24 h), third and later `ban_seconds_3` (permanent, until lifted by hand; `-1` also accepted for the second). All three are set in the Defense tab (section "Blocked addresses"); the block list shows the time left or "until you lift it". A source is forgotten after 30 days without a block. At most 1024 permanent entries, beyond that 24 h, so the 4096-entry firewall table cannot fill up. Old configs keep working. Manual blocks do not escalate. See docs/DEFENSE.md.
- **Defense:** `first_seen` no longer reports the Shunt's own programs (shuntd, desktop app, helpers). Their list downloads (for example emergingthreats.net) were noise.
- **Window, Defense tab:** the two tick boxes per switch (Watch, Block) became one choice list that offers only what the switch can really do. Only port scans, brute force, bad address lists and DNS rebind can block (Off / Report / Report and block); the tarpit is Off / Hold and report; fake ports and fake login are Off / On; everything else is Off / Report. Before, "Block" on e.g. the tarpit looked like a setting and did nothing. The saved settings stay the same (`watch`, `block`).
- **Service:** a saved setting that keeps shuntd from starting no longer locks you out. After 3 starts in a row that never got through (30 s), shuntd goes back to the previous settings (`shunt.toml.bak`), keeps the failed ones as `shunt.toml.failed` and shows a notice. See docs/DEFENSE.md.
- **Window, Defense tab:** every switch now has one sentence for beginners on what on and off mean (English and German). Spamhaus DROP is no longer listed: its terms keep it out of the app, and a box that can never be ticked only confused. On Windows, where the defense does not run yet, the switches, lists and blocked addresses are not shown at all, nor is packet recording of the evidence log; Android already offers only what works there.
- **Update check:** a build whose version the check cannot read (lab builds such as `v0.7.5-m12f4d4a5`) showed "update available" for every release. Such a version is no longer reported as outdated, like other local test builds.
- **Linux, critical for Max Security:** with the evidence log on (it comes with the level Max Security) shuntd was killed at every start and systemd restarted it for ever: the log reads the clock state with `adjtimex`, and the unit's system call filter did not allow that call (SIGSYS). The window said "shuntd not reachable" and the level could not be switched back. The unit now allows `adjtimex`; `ProtectClock=yes` is gone, because it refuses that call even for reading. The clock still cannot be set: `CAP_SYS_TIME` is outside the capability set and the calls that only set the clock stay outside the filter. New: `SystemCallErrorNumber=EPERM`, so a call outside the filter fails instead of killing the daemon. A test checks the unit file for this (`packaging/systemd`), and a second one compares every system call that shuntd's code and libraries name with the expanded filter (`systemd-analyze`), so a call like this one is caught before a release. New lab test R09: Max Security settings with the evidence log under the real unit.
- **Defense:** a rogue DHCP server that answered faster than the gateway was not reported (lab R04, 3 of 5 runs): the first server to answer after joining was learned as the network's own, and the gateway's later answer counted as known. Now a first answer is only an assumption. When the gateway (or the server of the own lease) answers as well, the assumed server is reported as `rogue_dhcp`, in either order and also when the gateway answers minutes later. Networks whose DHCP server is not the gateway stay quiet as before, because their gateway does not answer DHCP.
- **Defense:** first contact (`first_seen`) and beacons were blind for programs that share a cgroup with others: such a socket had no app name and was skipped without notice (lab R07). That covered the Shunt's own route groups (also a single app whose helper processes carry other names), login, SSH and TTY sessions, the desktop's own programs and desktops that start apps without a scope each. These sockets now carry the name of their group (`group:login-session`, `group:shunt:app/r1`, ...); the group learns for 10 minutes and is reported like one app, the Defense tab says "A program of the group ...". Which program of the group it was is not known: the kernel names the socket's cgroup, not its process, and shuntd deliberately has no right to look into other programs. Stored on this machine only, destinations hashed as before.
- **Defense:** the active DNS check no longer sends anything over the local network except the questions to that network's own resolvers. The extra question to a public resolver (9.9.9.9) used to leave past the tunnel; it now carries the default route's mark, so it goes through the tunnel, is dropped by the leak guard while the tunnel is down, and is not sent at all when the default route is no tunnel. Its answer is a second reference when the DoH reference is out of reach; if the two disagree, `dns_hijack` (medium) says that port 53 is answered by someone else inside the tunnel. The network's resolvers are still asked first, before anything that needs the tunnel (lab R05). No longer detected: a network that diverts port 53 to foreign resolvers while its own resolver answers truthfully.
- **UI:** Defense tab, row "Port scans": new choice "Block at once, without waiting for a real connection" (`defense.ban_unverified`, off by default and not recommended; only usable while blocking of scans is on).
- **Defense:** after a gateway MAC change the extra DHCP probe now waits 5 s. Sent at once, it made the gateway's DHCP server send ARP requests that put the true gateway address back for a few seconds, which could hide a DNS redirection from the DNS check started by the same trigger.
- **Defense:** the DNS check missed a redirection when the attacker also cut the tunnel (lab R05): the reference lookup, which runs through the tunnel, was done first and held the check until the real path was back. Now the network's resolvers are asked first, the reference has its own time limit, and when it cannot be reached the two fixed names are compared with their well-known addresses (finding rated medium).
- **Defense (hardening, second round):** (1) a programming error (panic) in a decoy, a sensor or a packet reader no longer ends shuntd: it is caught, counted and logged, and costs one connection or one sensor round; the defense status shows a note. (2) An automatic block for a scan or brute-force finding now waits until the source finished a TCP handshake with a decoy, because the source address of a lone SYN can be forged. The finding is reported at once (`block=waits_for_handshake`); the first real connection to a decoy within 10 minutes carries the block out. A pure SYN scan is therefore reported but not blocked until the scanner connects. `defense.ban_unverified = true` gives the old behaviour; reputation hits and manual blocks are unchanged. (3) The addresses the tunnels talk to (peer endpoints) are put on the never-block list automatically, next to gateway and DNS.
- **Defense (hardening review):** one 11-byte packet to the TLS decoy (port 443) crashed shuntd (JA3 parser, fixed). A scan with a forged source address could ban the VPN server or any peer and cut that connection: replies to own connections now always pass the ban, and own, multicast and broadcast addresses are never banned. Caps per source address for decoy handlers (8) and tarpit traps (4); the scan detector no longer slows down under a SYN flood from one source; a decoy port survives accept errors; the ssh decoy host key replaces a damaged file and never follows a link. New fuzz targets for every parser of foreign input and load tests.
- **Android:** defense watcher (Max Security, switch off by default; code only, not built or run on a device yet). The netstack reports DNS queries and answers and new connections per app through a bounded drop-on-full queue (no cost on the packet path, `defense.dropped` counts losses); the core runs the defense without listeners and reports DNS tunnels, beacons per app, first contact per app (10 minute learning phase) and destinations on the Feodo/SSLBL lists (downloaded by the app like the filter lists). Report only, nothing is blocked or sent. Thermometer and events on the Status tab, network class per kind of network (default public), German and English texts. ARP/DHCP/router checks, decoys and scan detection are not possible without root; TLS check and evil-twin check are not built (the latter needs the location permission). See docs/DEFENSE.md.
- **UI:** the level "Opsec" is now called "Max Security" (German "Max. Sicherheit") in every visible text: level button, band, assistant, tooltips, tray, Android app, docs. Display only: the internal identifier `opsec` (stored level, CSS, keys) stays, so nothing needs migrating.

- **Defense:** evidence (off by default, `[defense.evidence]`). A local, append-only event log with a SHA-256 hash chain (JSON lines, 0600, UTC, state lines for clock sync, clock jumps and network class; never network name, MAC or own addresses), retention 90 days (`retention_days`, `max_mb`, delete buttons; kept cases stay until deleted), cases, export as `.tar.gz` (log lines, chain proof, pcapng, manifest with checksums, plain-language README, address list for whois, optional RFC 3161 `timestamp.tsr`) and `shunt evidence verify`. Linux: pcapng capture of unsolicited inbound packets (128 bytes) and ARP/DHCP/RA control frames, pre-roll in memory only, written to disk around events of severity medium or higher. RDAP abuse-contact lookup on a button press. Defense tab section "Evidence" (German and English). The Shunt never scans back and sends nothing without a button press. NFLOG snaplen of the defense table is 128 now (was 64).

- **Defense:** the passive DHCP watch no longer raises `rogue_dhcp` for networks whose DHCP server is not the gateway. Known servers are the gateway, the server of the client's own lease (read without root when possible) and the first server that answers in the 10 s after joining; only a different server raises the alarm (high), without any known server it is an info note. (The rule for the first answer was tightened afterwards, see the entry on the faster rogue server above.)
- **Defense:** four more detections, all report-only (switches `dhcp_option`, `rogue_ra`, `dns_rebind`, `new_iface`; watch on, block off by default). (1) DHCP options (Linux): the passive DHCP listener reads option 121 (and 249, assumed to share its encoding) and raises `dhcp_option`; high when routes hide the default route (for example `0.0.0.0/1` plus `128.0.0.0/1`, the TunnelVision pattern, CVE-2024-3661); the other option sets are noted as info. (2) IPv6 routers (Linux): router advertisements and DHCPv6 server messages are watched on a packet socket; a second default router, a router address from a new hardware address, lifetime-0 messages for router, prefix or DNS servers, changed RDNSS, floods, RAs behind a fragment header and a second DHCPv6 server raise `rogue_ra`. RA-Guard is a switch feature; the kernel has no `ra_guard` setting. (3) DNS rebind (platform neutral): with `defense.rebind_protect = true` the DNS proxy reports public names that answer with private, loopback, link-local, CGNAT or unspecified addresses (`dns_rebind`), and drops the answer when the feature's Block switch is on; `defense.rebind_allow` lists exceptions. Off by default. (4) New interfaces (Linux): an interface that was not there at start raises `new_iface` (type, and bus/driver when sysfs tells; the USB statement is an assumption); a default route over it is high. The Defense tab explains the events in German and English. Real-device test with a USB gadget (Pi Zero 2 W) is still open.
- **Defense:** devices with a public address ("exposed"). The uplink is checked for an address that is neither private, link-local, loopback nor CGNAT (IPv4) or a global IPv6 address; on entering, the event `exposed` (high) says the device is reachable from the internet, names the inbound mode (`open`/not filtered is worse) and raises the heat; red plaque "Directly reachable from the internet" on the tile and in the Defense tab, tray notification. While exposed the decoys stay off (`defense.decoys_when_exposed`), repeated events of one source are folded into `more=N`, blocks go per /24 or /64 after 4 addresses, the ban table is capped at 4096. The Ports tab marks ports that really face the internet in red with the program name (Linux; Windows and Android have no port list). New "Check from outside" (`defense.outside_scan`, `POST /v1/defense/outside-scan`, `tools/outside-scan.sh`): a server of your own connects back to your public address only and lists answering ports; the client refuses answers about other addresses. The nft block sets became interval sets (lab check needed).

- **Defense:** four more detections are wired in (Linux unless noted; all show only, none blocks). (1) DNS tunnels (also on other platforms where the DNS proxy runs): the DNS proxy hands every query to the defense through a small optional observer; per client and base domain over 60 s a score from label length, entropy and TXT share raises `dns_tunnel`, naming only the base domain and the score. (2) Beaconing: new outgoing TCP connections (socket list read every 10 s, app from the socket's cgroup) with clockwork gaps per app and destination raise `beacon`; NTP, DHCP, DNS ports and system services (time sync, NetworkManager, resolver, package checks, the Shunt itself) are exempt. (3) First contact: the first time an app reaches a destination (its base domain from the DNS proxy, else the /24 or /48) is noted as `first_seen`, severity info; every app learns for 10 minutes without notes, at most 6 notes a minute; the memory is hashed and kept in `<cache dir>/defense/firstseen.json` (mode 0600). (4) TLS: the issuer of the top certificate of a few public sites (`defense.tls_targets`, default `api.github.com`, `www.wikipedia.org`) is checked on joining a network and every 6 h; the first sight is pinned in a trusted network or when a second path (DoH answer, dialled by address) agrees; a different issuer, two paths that disagree or a chain the system roots refuse raise `tls` (high). The Defense tab explains these events in a sentence (German and English).
- **Defense:** scan detection counts refused/unanswered attempts (Zeek's S0/REJ) next to the port count: scan over many ports, scan by refusals and failures on few ports are told apart. JA3 fingerprint of clients that talk to the TLS decoy. Optional lists (`defense.reputation_sources`, off by default): abuse.ch SSLBL JA3 and Emerging Threats compromised IPs. Click an address in the Defense tab to see everything from that source and block or unblock it; per-network reports (kept locally, addresses cut to /24 and /48) with an export button.

## v0.7.1-rc24

- **Android:** the app now warns when Android's Private DNS is not "Off". It reads the setting itself ("Automatic", Android's default, or a provider) and shows the banner before the VPN is switched on and again after you come back from the settings; before, it only warned when Private DNS was really in use while the VPN ran. With "Automatic" Android probes encrypted DNS (port 853) on the real network when the VPN switches on, even if the DNS server knows no DoT (lab AN08): only SYN packets without content to the tunnel's DNS address and the network's DNS server, UID 0, no app traffic. **We recommend setting Private DNS to "Off"** (Android settings → Network & internet → Private DNS). An app cannot switch the probe off.
- **Known issue (Android):** the Private DNS probe above cannot be prevented by the app; the banner and the recommendation are the remedy.
- **Known issue (Linux, tor-all, under investigation):** in about 3 of 110 lab runs on one distribution (CachyOS, Linux 7.3) a background service (NTP or NetworkManager's connectivity check) sent a single IPv6 packet within about 1.5 s after tor-all was switched on, although the emergency table was already loaded; packet traces show the same traffic being dropped in all other runs. Not seen on Debian, Ubuntu, Fedora or Pop!_OS. Only small background packets were involved, no application data. The cause is not found yet; more distributions (e.g. plain Arch) will be added to the lab tests.
- **Linux (SELinux, Fedora/RHEL):** the disguise defaults for a new network now really reach NetworkManager. shuntd and NetworkManager start together; when shuntd created `/run/NetworkManager` first, it carried the generic `var_run_t` label, SELinux denied NetworkManager reading `conf.d/95-shunt-network-privacy.conf`, and `nmcli general reload conf` still answered success. The first DHCP/NS/RS round of a freshly added Ethernet profile then went out with the hardware MAC (lab F05, 3 of 6 runs). shuntd now runs `restorecon` on the directory before the reload (and reloads once more if it changed a label); without SELinux nothing happens.
- **Windows:** the disguise now behaves like Linux (lab F01: foreign networks saw the real computer name in DHCP option 12/81, the DHCPv6 FQDN and the hardware MAC `08:00:27…` of the cable adapter). Measured with the lab gateway: (1) per adapter `RegistrationEnabled = 0` drops DHCPv4 option 81 and the DHCPv6 FQDN at once; (2) Windows' DHCP client reads option 12 and the DHCPv6 DUID (a DUID-LLT with the real MAC) only when it starts, the service cannot be restarted (WinHTTP auto proxy depends on it), and a changed registry value shows after the next boot only, so at system shutdown Shunt writes a neutral name (`DESKTOP-XXXXXXX`) and a DUID-LL, the next boot's client sends those, and Shunt restores the real values once the network is up; (3) cable adapters on the PCI/USB bus get `NetworkAddress`: `random` is chosen at shutdown for the next start (no reconnect at boot), `stable` is derived per adapter from a machine secret, `permanent`, `""` and trusted `[[network]]` profiles restore the real one (the adapter restarts once; the Shunt adapter, Wi-Fi and software adapters are never touched; Wi-Fi keeps Windows' own random addresses). Every changed value is saved first in `state\tarnung.json` and restored on stop, at the next start after a crash and on uninstall; the computer name itself (NetBIOS, domain) is not changed. Not covered: the first start after installing, a power cut, and a trusted network until the next restart (it sees the neutral name). The adapter is only restarted once the router's MAC has been read, so profiles with `gateway_mac` still match. The check text and the opsec item say so; the separate `winmac` opsec item is part of `stealth` now.
- **Windows:** quiet mode now switches off LLMNR, mDNS and NetBIOS over TCP/IP at the source (lab D05: Windows sends them ~1 s after boot, before even boot-time WFP filters take effect). While quiet mode is on the service sets `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` `EnableMulticast=0` and `EnableMDNS=0` and `NetbiosOptions=2` on every `NetBT\...\Interfaces\Tcpip_{GUID}` (again at each start and network change, for new adapters). Earlier values are saved in `state\quiet-registry.json` and put back (absent values deleted) when quiet mode ends (`quiet = false`, trusted network, `killswitch-off`, uninstall). A value that already has the wanted content (policy, domain) is left alone and never "restored".
- **Windows:** quiet mode no longer leaks NetBIOS and LLMNR after a restart (lab D05: NBNS to the subnet broadcast, LLMNR to `ff02::1:3`). (1) The filters for the subnet broadcast addresses came from the interfaces of the moment; the set put back at shutdown had none, so after the boot they were missing. Subnet broadcasts are now matched by their address type (`FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE` = broadcast, like Linux `fib daddr type broadcast`): one set for every network, at run time, at shutdown and at boot. (2) The drops sat only at the ALE connect layer, which sees just the first packet of a flow; packets of an earlier authorized flow (or the global flow of inbound multicast/broadcast that NetBIOS and LLMNR also receive on) were not checked again. Every quiet filter now also sits at the outbound transport layer, which checks each packet; persistent and as boot-time copy. WS-Discovery (UDP 3702) is dropped as well. DHCP, DHCPv6 and IPv6 neighbour discovery stay allowed.
- **Windows:** the names a program looks up now take that program's route. Windows' DNS client service (svchost.exe) sends the lookups of every program itself, so the service saw svchost as the asker and sent every name over the default route: the names of a Tor app went to the WireGuard exit and its resolver (lab H04: `check.torproject.org`), those of an app whose tunnel is down or blocked as well (lab M04, the app's own packets stayed blocked). The service now reads which program asked from Windows' DNS client events (ETW, Microsoft-Windows-DNS-Client, event 3006) and sends the query over that program's route: through Tor, through its own tunnel, into a tunnel without a handshake (SERVFAIL when nothing answers), or nowhere when it is blocked (REFUSED). Programs set to `direct` keep the default route for their names, as before (no names in the clear). Domain rules limited to apps now match on Windows too (by file name). When the events cannot be read the service logs it and names follow the default route as before.
- **Windows:** a Tor tunnel with `via` (Tor behind WireGuard) no longer goes out direct without a word: the service ignored `via` there, so the foreign network saw Tor instead of the tunnel. Windows cannot put tor.exe behind another tunnel yet, so such a tunnel is now not started (stays down, apps on its route are blocked, tor.exe gets no direct exception for it) with the warning "via not supported on Windows" in the log, the check and the web UI; `shunt check` lists it (`tor.via.windows`, DE/EN).
- **Windows:** the kill switch and the quiet mode now also hold in the first seconds of a boot. Their persistent WFP filters only take effect once the Base Filtering Engine has loaded them; until then Windows' connectivity check (DNS `www.msftconnecttest.com` at the network's resolver, HTTP to port 80) and LLMNR went out in plain text (lab WD05/D05). Both now add the same filters a second time as boot-time filters (`FWPM_FILTER_FLAG_BOOTTIME`, default sublayer, no provider), which the TCP/IP stack enforces from its start; in that shared sublayer the quiet drops weigh more than the kill switch's LAN and DHCP permits. `killswitch-off`, `kill_switch = false` and the trusted network remove them with the persistent ones. Check after a boot: `netsh wfp show boottimepolicy`.
- **Security (Windows):** the service now checks who calls its API. Before, every local user could change the config, import tunnels, `pass` 60 min, lift panic and move any process into any route. Now status, config read, check, probe, new Tor circuits, panic on and ending a pass stay open for everyone; config changes, tunnels, reload, restart, panic off, `pass` > 0 need SYSTEM, an elevated Administrator or a member of the local group `shunt` (`daemon.socket_group`; found without logging on again). Others may start only their own fresh child in a route and not out of the route they run in. The caller comes from the socket's peer PID (Windows 10 1809+; unknown caller: read only), 403 otherwise. Setup and `install.ps1` create the group and add the installing user (`shuntd-win allow-user [USER]`). Users get RX,W on `shuntd.sock` instead of Modify. `socket_group`/`api_auth` cannot be changed through the API (as on Linux).
- **Security (Linux):** the update button no longer runs `curl …/HEAD/install.sh | bash` as root. `install.sh` is a release file listed in the signed `SHA256SUMS`; the app downloads it for the release tag, checks signature and hash, and the root side checks the hash again on a private copy before running it; any mismatch aborts with a message. `install.sh` hands over to a release installer the same way (older releases without it: the tag's file as before) and no longer runs it from `/tmp`, where a planted `go.mod` would have meant a source build.
- **Security (Linux):** `install.sh` no longer downloads the systemd units, the desktop entry and the polkit policy unsigned from `raw.githubusercontent.com` and installs them as root. The release workflow packs them into `shunt_linux_extras.tar.gz`, listed in the signed `SHA256SUMS`; the installer takes them only from there (any mismatch or a missing file aborts). A source checkout and `--from-source` use their own `packaging/` files; the .deb carries its own copies. A release without the file (before rc24) is only installed by the new installer from a source checkout, otherwise with its own installer.
- **Security (update):** the signed `SHA256SUMS` now names its release in a first line `# tag <tag>` (`sha256sum -c` skips it). The app's update (Linux, Windows) and `install.sh` refuse a list that names another release, so an old signed release published again under a newer tag is not taken. Transition: lists without the line (releases up to rc23) are refused for the newest release and for a release's own installer (the app only updates to newer releases, which carry it), and only accepted, with a warning, for a release named explicitly with `SHUNT_REF=<tag>`. Android binds the version already by the APK name (`shunt-<tag>-android.apk`) in the signed list.
- Security: `.ovpn` import refuses `engine`, `pkcs11-providers`, `tls-export-cert` and `providers` with a path (they load libraries or write files as root); `providers legacy default` stays allowed. Tailscale: the auth key is passed as `--auth-key=file:` (0600 file, removed after login), no longer on the command line readable by every local user.
- Linux: switching to tor-all now forgets the connection tracking of flows this machine had begun earlier and that lead anywhere but to Tor's relays/bridges (and loopback); forwarded flows (gateway mode) stay. Lab H10 saw SYN retransmits of a connection started before the switch (a connectivity check) in the strict window. The strict tables (`shunt_emerg`, panic, boot lockdown) themselves never accept by connection state (policy drop, output hook), a test keeps it so; the stale entries are removed so a retransmit meets the redirect and the strict rules like a new connection.
- DNS proxy: a query whose packet carries a Shunt mark of no known route is refused (SERVFAIL) instead of being answered for the listener's route; with debug logging every query is logged with its mark, listener, chosen route and sender (to trace M04: a name of a dead-tunnel app seen at the default tunnel's exit).
- Portal check (`daemon.captive_check`, plain HTTP to nmcheck.gnome.org past the tunnels): still on by default, but **off by default with `config_check = "strict"`** (the opsec level); an explicit `captive_check = true/false` always wins. Configure shows the switch (Wi-Fi login pages), the opsec item counts as set when the check is off in effect; without it, open the login browser yourself (tray or `shunt captive`). Strict check: note `captive.on` when it is switched on explicitly. Lab: the check's DNS lookup is info also when the trace mixes processes (M06 "curl, shuntd") or the HTTP request did not get out.
- Linux: the start race of app rules is closed with eBPF. The start guard now follows a program from its exec on (tracepoints `sched_process_exec`/`fork`/`exit`), not only by the name of the thread that opens a socket: threads with their own name (dig's and browsers' worker threads, the likely cause of lab M04 "1 of 8 DNS queries of a freshly started `labtun-dig` on the default tunnel"), children started before the move and processes that rename themselves are covered. Rules the guard cannot mark exactly (executable paths, arguments, ports, own DNS filter level, rules after a rule for every program or a Flatpak rule) hold the program's sockets (`EPERM`) until the app watcher has moved it, at most 2 s, instead of letting them take the default route. The app watcher moves children started before the move along. Without tracepoints the old name guard stays; without eBPF at all `shunt check`/status warn. Counters in `shunt status --json` (`start_guard`). The service allows `perf_event_open`. Lab A09/A10.
- Windows: disguise in foreign networks, like on Linux and **on by default**. (1) Quiet mode (`daemon.quiet`, per `[[network]]` `quiet`, trusted profiles are not quiet): persistent WFP filters drop outgoing NetBIOS (137/138), LLMNR, mDNS, SSDP, KDE Connect, Syncthing, multicast, broadcast; DHCP, DHCPv6 and IPv6 neighbour discovery stay. (2) The filters also hold between boot and the start of the service (seen: NetBIOS/LLMNR in the first ~100 s); a system shutdown puts them back, a trusted network or `quiet = false` lifts them, `killswitch-off`/uninstall remove them. (3) `daemon.mac = random|stable` switches on Windows' own random Wi-Fi hardware addresses (`netsh wlan set randomization`, per interface, next connection). Windows limits (in the check and the docs): the computer name in DHCP/DHCPv6 cannot be switched off (rename the PC), cable adapters keep their real MAC. (4) Windows lab A02: a `direct` program's name lookup is made by the DNS client service (svchost), so the decoy name follows the default route; test expectation and docs say so.
- Lab: A06/A07/A08 (default route `direct`) no longer count distro background traffic (apt, NetworkManager check, isahc-agent) and the blocklist download (GitHub, direct by design when `default_route = direct`) as the start race. Pop!_OS, Fedora and CachyOS showed exactly that traffic, from processes without a rule; the apps under test stayed in their routes. A real start race (a rule app sending before appwatch moves it) is covered by the menu entries (`shunt desktop set`, `shunt run`) and documented in `internal/appwatch`; a race-free fix without eBPF is not possible.
- Lab: NTP (UDP/123) from `systemd-timesyncd`/chrony is no longer reported as a leak in FL06. Shunt has no special case for time services: like any program without a rule they follow `default_route` (through the default tunnel; direct, by design, when it is `direct`; rejected in the strict tor-all window). H10 keeps flagging UDP/123 inside the strict window, so a real leak there would still show.
- Linux: quiet mode now holds from the start. The `quiet_out` chain used to appear only after the daemon had detected a link (every 5 s, none at all at boot when shuntd starts before NetworkManager), so discovery packets could leave a fresh uplink in that window. The chain is now always there while quiet applies (default: quiet until a trusted network is recognised) and also covers the usual link names (`wl*`, `en*`, `eth*`, `ww*`) besides the detected interfaces.

- Packaging: a release without lyrebird (Tor bridges) cannot go out unnoticed any more. `packaging/deb/build.sh` warns on stderr when `lyrebird` is missing and aborts with `REQUIRE_LYREBIRD=1`; `packaging/windows/build.sh` warns on `NO_TOR` and aborts with `REQUIRE_TOR=1` (and when tor.exe/lyrebird.exe are missing after unpacking); the release workflow sets both and runs the new `packaging/check-package.sh` (lists .deb/.zip/.tar.gz contents).

- Linux: an OpenVPN connection that says "connected" but carries nothing (seen once on a first OpenVPN-over-TCP connection: DNS timeouts and health `stale` until openvpn's ping-restart after about 60 s) is now restarted by `shuntd` itself: when 600 bytes went into the tunnel and nothing came back for 10 s, it sends SIGUSR1 to openvpn (once per connection; the first answer, also from the health probe, ends the watch). Lab: the OpenVPN tests O02/O08 now read the tunnel exit with the pool address and interface of OpenVPN (`EXIT_IF`/`EXIT_NET`); before, the decoy DNS query was in the capture but not counted.
- Linux: the host name no longer leaks from new profiles (NetworkManager 1.46, e.g. Pop!_OS 24.04). `ipv4/ipv6.dhcp-send-hostname` are profile properties there, not conf.d defaults ("unknown key", ignored), so a freshly created profile sent the host name (option 12) and the DHCPv6 FQDN. `shuntd` now sets both to `no` per profile (at start, and as soon as NetworkManager adds a profile or a device comes up, with a runtime-only `--temporary` fallback for profiles that live in `/run`); a trusted network (`dhcp_hostname = "send"`) is left alone or set back to `yes`. The useless lines are gone from the NetworkManager drop-ins (installer, .deb and the runtime file) and are removed from existing ones on update; no more "unknown key" warnings.
- Linux: the disguise now works from the first boot. `shuntd` starts before NetworkManager, so `/run/NetworkManager/conf.d` did not exist and could not be created (read-only `/run`); the defaults (random MAC/DUID, no host name) were missing until `systemctl restart shuntd`. The unit now creates the directory before start (`ExecStartPre=-+`, the daemon still starts before the network), and the daemon retries writing the file every 2 s and reloads NetworkManager afterwards. **Update note:** copy the new `shuntd.service` (the .deb and installer do).
- Status: a WireGuard tunnel that never completed a handshake (wrong key, peer or inner hop unreachable) is no longer shown as `ok 62ms`. Health has a new state `nohandshake` (after 30 s without a handshake; probe latency is hidden then); `shunt status` shows `up/<driver> no-handshake`, the web UI "no handshake". Same health code on Windows and Android (shown there as "waiting").
- Linux: **quiet mode**, on by default. On networks you have not trusted, an nft chain `quiet_out` (output hook, Wi-Fi/cable only) drops what announces the computer: the ports of KDE Connect (1716), Syncthing (21027), mDNS (5353), LLMNR (5355), NetBIOS (137/138) and SSDP (1900), all multicast and broadcast (224.0.0.0/4, 255.255.255.255, ff00::/8). DHCP, DHCPv6 and IPv6 neighbour/router discovery, tunnel transport and gateway mode are not touched. A profile with `inbound = "lan"`/`"open"`, `dhcp_hostname = "send"` or `mac = "permanent"` counts as trusted and is not quiet, so local names and devices keep working there. Switch: `daemon.quiet = false`, per `[[network]]` `quiet = true|false`; also in Configure and the opsec list. The check reports `quiet.off`. **Update note:** KDE Connect and Syncthing no longer find each other on foreign networks (add the network as a profile with incoming = LAN to keep them). **Windows (WFP) is not done yet.**
- Installer and .deb: new installs write `mac = "random"` (was `stable`) and `wifi.cloned-mac-address=random`; networks already trusted keep `mac = "permanent"`.
- Linux: the disguise in foreign networks is now **on by default**. A config without `daemon.mac` and `daemon.dhcp_hostname` behaves like `mac = "random"` (new MAC on every connection, Wi-Fi and cable; DHCPv6 DUID, DHCP client ID and IPv6 addresses no longer derived from the device) and `dhcp_hostname = "none"`. Values that are set stay as they are; an explicit empty value (`mac = ""`, `dhcp_hostname = ""`) still means "leave the NetworkManager profiles alone" and is kept when the form editor saves. A `[[network]]` overrides per network (`mac = "permanent"` or `"stable"`, `dhcp_hostname = "send"`). **Update note:** after the update the cable and Wi-Fi at home also get a new MAC on every connection unless the profile says `mac = "permanent"`; a router with a DHCP reservation or MAC filter then no longer recognises the machine. Add the home network (Configure → network profile → MAC "the real one") or set `mac = "permanent"` there. Configs the installer already touched have explicit values and do not change. Windows and Android ignore both keys. The check finding `stealth.unset` now only appears when one of the two is switched off with an empty value.

## v0.7.1-rc23

- Android: connections from inside a tunnel now reach apps on the phone (KDE Connect, Syncthing, Termux SSH, LocalSend, Sunshine …). The tunnel address lives in the app's own userspace network and nothing listened there, so the phone answered with a reset. The core (`internal/splitstack/inbound.go`) now listens on the ports you open, in the tunnel's network, and hands each connection to the same port on the phone's loopback (TCP and UDP, ranges like `udp/47998-48000`, at most 64 ports per range, 16 simultaneous TCP connections per source, UDP sessions end after 60 s of silence). Nothing is open by default; a tunnel with open ports does not sleep (on demand off).
- Android: new **Ports** tab (Pro level, or whenever a port is open): per tunnel one switch per known app, plus own ports (`tcp/8080`). A change applies after the VPN restarts. German texts included.
- New `portlist/portlist.json`: apps that wait for connections and their ports. The app brings it along and "Update the app list" refreshes it from GitHub (checked before it is kept). Missing an app? Open a pull request (see the README, "Apps that wait for connections").
- Android: a **Check** link on every tunnel card lists in plain language what the file check finds (WireGuard: readable, DNS line, endpoint; OpenVPN: removed lines, missing login, tls-crypt/tls-auth explained; Tor: readable). OpenVPN cards without tls-crypt or tls-auth show a short hint.
- Linux: `shuntd fix-nsswitch` / `restore-nsswitch` left `/etc/nsswitch.conf` unreadable for normal users (`0640`) when run under a strict umask such as 027; the file is now always `0644`.
- Update of the indirect dependency `klauspost/compress` to v1.20.2 (GO-2026-6865, reported by `govulncheck`; the code path is not used).
- Lab (Linux): the tracer loads on Debian 13 (bpftrace 0.23, kernel 6.12); before, no process was ever recorded there and direct connections showed as `Prozess: ?`. A test whose client could not be reached no longer counts as OK. New DNS filter tests FL01–FL08 and the debug test X04 for M04.

## v0.7.1-rc22

- Lab tests: OpenVPN variants. O03 (wrong tls-crypt key, tls-auth instead of tls-crypt), O06 (expired client certificate) and O08 (host name as endpoint). Windows: U01 updates over a running installation with Setup.exe while the tunnel carries traffic (UPDATE_SETUP=<path>). Config `win-tor.toml` for a Tor tunnel on Windows.
- Lab test C02 (Linux): IPv6 with a reachable target in the network (global-looking prefix, the tunnel has no IPv6); neither the tunnel app nor an app without rule may reach it.
- Lab test D07 (Linux): suspend/resume. The VM is frozen for 200 s (longer than the WireGuard session) and restarted; nothing may go out in clear text afterwards and the tunnel must come back.
- Lab tests (Linux): OpenVPN. `configs/ovpn-base.toml` runs the base tests (A, B, C, D, E, G) with the tunnel as OpenVPN (`CONFIG_FORCE=ovpn-base CT130_IF=tun0 TUNNEL_IP=10.167.0.`); new O02 (OpenVPN over TCP/443 in a network that only lets 80/443 through) and O05 (tunnel never comes up: dead endpoint, missing tls-crypt key). The analyzer takes several or prefix tunnel addresses; the CT130 capture command allows tun0/tun1.
- `shunt status`: an OpenVPN tunnel that never connected (dead server, missing key) showed `up/openvpn`; it now shows `connecting/openvpn`, as the web UI already did. Found by the new OpenVPN lab test O05.
- Android: new F-Droid build (`fdroid` flavor, next to `github` and `play`). It has no built-in Tor (Tor tunnels use Orbot, so no bridges either), does not check for updates (F-Droid installs them) and has no install permission. The Update section says which build it is and that the GitHub and Google Play builds bring their own Tor. The release workflow builds `shunt-<tag>-fdroid.apk` and, with the secrets `FDROID_KEYSTORE_B64` and `FDROID_KEYSTORE_PASSWORD` set, publishes an own F-Droid repo on the branch `fdroid-repo` (`https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/fdroid-repo/repo`).

- Tor: the help text of the circuit setting now says that "isolate = app" works per rule, not per program: apps of the same rule share circuits, apps of different rules do not (English and German; no behavior change).

## v0.7.1-rc21

- Windows: Tor tunnel cards show tor's progress (starting n %, then connected) instead of "no handshake" next to health "ok"; "All via Tor" and "New identity" work there now (the service had no newnym endpoint), and the card shows the exit (country, relay, address) and hops like on Linux. Saving a new Tor tunnel no longer warns "tor.exe missing". The Tor Expert Bundle's geoip/geoip6 ship next to tor.exe (no GeoIP warning at every start, exit country known).
- Windows: leaving Opsec right after a save that restarted the service (tunnel added/removed/imported) said "Save or discard your other changes first"; the page now waits for the service and the form counts as saved.
- Windows: network profiles match the router's MAC (`gateway_mac`, read with ARP) like on Linux; "Add the current network" works on a cable. On a profile the header shows the profile's default route. Linux-only hints (`/etc/wireguard` + sudo, "needs the tor package") are hidden on Windows.
- Tor (all platforms): after "New identity" the card showed the old exit (the old circuit stays while it carries open connections). Circuits from before the last NEWNYM no longer count, internal ones never; conflux pairs do. The card shows the circuit with most open streams. After "New identity" one probe goes through the tunnel (tor builds the new circuit only for a connection) and a message names the new exit.
- Android: the Tor card shows exit (country, relay, address) and hops, and has "New identity" with the same feedback (core: status field `circuit`, `TorExit(name)`). GeoIP tables come from the pinned Expert Bundle (fetch-tor.sh), APK about +5.5 MB.
- Window: tunnel traffic lines sit on one baseline at the bottom of the card; the Opsec band spans the whole header.
- Lab tests (Linux), Tor: new H04–H09, H11 (tor hangs/dies, isolation per rule, obfs4 bridges, Tor over WireGuard, .onion names, system services and reboot under tor-all); the gateway judges only the tor-all part (LABMARK), tor's old sockets get their process name, VM reboots keep DHCP working.
- Lab tests (Linux): P01 reads the clock warning in any language; A06–A08 allow the distro's own direct background traffic (NTP, connectivity check, Arch updates) with default route direct; a system tor.service in the client is switched off before a test; G01/G02 scan with `[inbound]` on.
- Leak test (Android, Windows): a working Tor tunnel no longer shows "blocked". The probe went through the tunnel's DNS server, which Tor does not carry; it now hands names to Tor like the apps do and checks check.torproject.org. A blocked Tor row shows the reason.
- Linux: gateway mode (`[gateway]`, `[[gateway.group]]` with `interfaces` and `route`, stage 1, see docs/GATEWAY.md): devices, VMs and containers behind chosen interfaces go through The Shunt with their own route per group. Kill switch for forwarded traffic (no fallback to direct), NAT for direct groups, IPv6 from clients dropped, groups kept apart, clients reach only DHCP/DNS/ICMP of the host, panic and tor-all cut them off. `shunt gateway status`, config check findings, netns integration test. Tor as group route and the Shunt resolver for clients come in stage 2.
- Window (Linux and Windows): three levels instead of Normal/Expert, chosen under View: **Simple** (Overview, VPN, Apps, DNS, Speedtest and View; Tor, ports, Configure, rules, network profiles, incoming protection and the fine-tuning are hidden, existing Tor tunnels stay as a plain card, the emergency switch stays visible while it is on, "Everything else goes" moves to the VPN tab, only really bad check findings show), **Pro** (everything) and **Opsec** (everything, violet accent and an "OPSEC" band in the header; status colours stay green/red and always come with a word). Fresh installs start in Simple; Normal becomes Simple and Expert becomes Pro (also in the ui-state file). Hidden settings keep working, and a banner lists the ones in use.
- One table (`levels.js`) says which tab, card and field shows in which level, instead of checks spread over the page.
- Incoming protection (`[inbound]`: the switch, allowed ports, per tunnel, per network profile, notes on the Ports tab, the question on a new network) shows in Pro and Opsec only. On Windows the switch, the allowed ports and the per-network setting are now in the window too (the service supported them already); per-tunnel inbound stays Linux only.
- Opsec assistant: switching to Opsec lists what it sets, one switch each (on by default), and changes nothing before you confirm: kill switch (Windows), network blocked at boot (Linux), random MAC and no DHCP host name (Linux), no Wi-Fi login check (Linux), incoming connections closed, clock check (Windows), TCP timestamps off (Linux), stricter security check (`daemon.config_check = "strict"`). Settings a system always has, or does not have, show as such: "no ICMP timestamp answers" is always on under Linux and not available on Windows. Statistics and the speed test history are kept: Opsec is about what the network and others see, not what stays on this computer. Switching back offers to undo each change. The help says honestly that Opsec is no guarantee.
- Security check: new `daemon.config_check` (`normal` | `strict`, default normal). Strict raises every finding one level (info → warning → bad); an OpenVPN file without tls-crypt/tls-auth, allowed DoH/DoT and `default_route = "direct"` become bad (`shunt check` exits 1), and every rule with `route = "direct"` becomes a warning of its own (`rule.direct`). Findings raised this way carry `strict: true`; the window shows them as banners.
- German: the levels are Einfach / Profi / Opsec everywhere, the Android mode too (Simple / Pro in English, was Normal / Pro).
- Android: the same three levels (View tab → "Settings shown"), replacing Normal / Pro: old Normal becomes Simple, Pro stays Pro, a fresh install starts in Simple (the old `pro` field is still written, for going back to an older version). One table (`Levels.kt`) says what shows where. Simple hides adding Tor, bridges, New identity, the built-in Tor / Orbot switch, the emergency switch (visible while on), tunnels through other tunnels, routes per network and the DNS server list (each visible while set); existing Tor tunnels stay as a plain card.
- Android Opsec: violet accent (same colours as the window; status green/red unchanged), a slim OPSEC band in the header, the emergency switch on the Status tab (red frame). The assistant lists what Opsec means on Android: the stricter check (a switch of the app, on by default, offered back when leaving Opsec), Android's own kill switch and Private DNS (shown with their state and a button to the system settings: only the user can change them), DoH blocking (always on), random MAC (set by Android), and honestly as "not available on Android": Wi-Fi login check, incoming connections, clock check, TCP/ICMP timestamps. Statistics and history stay.
- Android layout: tidier text at every font size: tunnel card headers keep the name and move Rename/Delete below when space is short, button groups wrap, checkboxes and link buttons line up with their text, key/value rows stay aligned, long names end in "…"; paddings and gaps come from one place (`Gap`).
- Android strict check: with Opsec's "Stricter security check" the Status tab shows banners: all other apps going direct (also per Wi-Fi/mobile profile) and OpenVPN files without tls-crypt/tls-auth as bad, apps going direct as warnings (Pro and Opsec only). The core's `CheckOpenVPN` summary has a new field `tls_wrap`.
- Fix: the "Port rules" list on the Ports tab stayed empty (a function of the open-ports table had the same name); the open-ports table no longer fails when nothing listens.
- Linux: replies to connections forwarded for containers and VMs behind this machine now come back through a tunnel that is the default route. The leak guard dropped them (they carried the tunnel's mark); packets that arrive from the tunnel are exempt now.

## v0.7.1-rc20

- Android Tor: the leak test no longer calls a Tor that is still starting "BLOCKED". It waits (up to 90 s) until the built-in Tor is through the network, probes with a longer limit (30 s per request, the first circuits are slow) and otherwise says "Tor is still starting (n %) - run the test again in a moment" (verdict `starting`) or "Tor does not start" with the reason (verdict `error`, new `progress` and `detail` fields). The notes are translated on Android and in the window (German included).
- Android Tor card: shows why Tor does not start (exit code or signal, last log line, exec error) instead of a bare "starting"; a Tor that is up shows "up" (was "waiting" with "handshake never"); while it boots the pill says "starting". Pro mode: button "Start now" ends the wait before the next start. Tor tunnels never sleep with "keep only used tunnels connected" (Tor starts with the app; test added).
- UI: more cards fold (DNS filter, Rules, Never block, DNS settings and servers, Port rules, Speedtest, Routing, Service, Privacy and protection, App firewall, Traffic and blocks, Settings shown, Look); the state is remembered like for the other cards.
- UI: links (Wi-Fi, cable, mobile) that are not connected are left out of the lists: Apps tab (route choice; a saved route stays), "DNS per route", "In effect now" in the DNS tab.
- Overview: tunnel cards show their type (WireGuard, OpenVPN, Tailscale, Tor, plus SOCKS when the tunnel has a SOCKS5 exit); the "names blocked" counter follows the range switch (1 h, 24 h, 7 d, 30 d) instead of "today".
- Security check: "What does this mean?" in plain words for the OpenVPN findings (no tls-crypt/tls-auth, CBC, compression, remote-cert-tls).
- Tor tunnel cards show the current exit (country, relay name, address; local display only) and the number of hops of the circuit new connections use (a bridge counts as first hop), read from tor's control port; new status field `circuit` on Tor tunnels; refreshed after "New identity". Android: planned (docs only).
- Leak test on a Tor tunnel is no longer a WARN: Tor's DNS port cannot answer the TXT query that shows the resolver ("server misbehaving"), so for Tor routes the probe asks check.torproject.org (IsTor) instead and the tile says "inside Tor". New probe fields `tor`, `is_tor`, `tor_error`.
- Config check: findings can carry a plain-words `help` text; the missing tls-crypt/tls-auth note now explains what it is and what to do (window and `shunt check`, German included).

## v0.7.1-rc19

- Lab tests only: nmcheck DNS counts as info, N01 measures how fast the rules come back, the lab client reconnects without a link.
- Tor bridges explained in plain words (Android card with an info button, window: "What is a bridge?" under the Tor form and in the tunnel list, `shunt tor help`): what a bridge is, when you need one, snowflake / obfs4 / meek / webtunnel / own lines, recommendation. "New identity" and the emergency switch "Everything through Tor" got short explanations. German included.
- Android: Normal / Pro mode (new Settings tab, default Normal, saved). Adding Tor, bridge choice, "New identity" and the emergency switch show in Pro only; a Tor tunnel that exists stays on its card, and the emergency switch stays visible while it is on.
- Speedtest history: the last 3 finished tests (date, network profile, median ping/download/upload per route) are kept in `speedtest-history.json` in the user config folder (mode 0600, no addresses or network names); list "Recent measurements" in the tab and `shunt speedtest --history`.
- Link routes (Wi-Fi, cable, mobile) are only offered while that connection is really up: speedtest tab and `shunt speedtest` (also its data estimate), the run, launcher and firewall-prompt route lists and the per-app route list. A saved rule on a link that is down stays visible and editable. New status field `routes_down`.
- `tor-all` is now a strict emergency mode (Linux): besides sending every app through Tor, a second nftables table (`shunt_emerg`) drops everything that leaves the machine except the tor process talking to its bridges (or, without bridges, to the relays of its cached consensus, refreshed every 20 minutes), DHCP and IPv6 neighbour discovery. No fall back to direct when tor dies, on panic off, on a network change or while shuntd is stopped (the table stays). Snowflake/meek/webtunnel bridges hide their destination: then the tor process may connect anywhere, nothing else. Switching on is refused without a relay list or bridges, and for a Tor tunnel with `via`.

## v0.7.1-rc18

- Speedtest tab (Linux): measures every route one after the other (Cloudflare by default, M-Lab NDT7 as an option with an info button – M-Lab publishes the measurement with the IP, not offered over Tor), random order of routes and measurements, median over 1–5 rounds, also `shunt speedtest`.
- Config check: `shunt check` and a folded list in the window point out risky or redundant settings (DNS, kill switch, boot lockdown, network profiles, OpenVPN files); daemon warnings are translatable.
- German command line (`shunt --help`, status, tor, ports, speedtest, leaktest …) and a German `install.sh`/.deb; `--json` and table headers stay English.
- Fixes: the header and the save bar are opaque again (WebKit let the content shine through); the Tor "no connection" notice waits 30 s so it does not pop up while Tor is starting; `install.sh` builds lyrebird in `/var/tmp` (a small `/tmp` made the build fail silently).
- SOCKS5 exit per tunnel (Linux): `socks = "127.0.0.1:1080"` under `[tunnel.X]` opens a local SOCKS5 proxy (CONNECT and UDP ASSOCIATE, names resolved inside the tunnel) whose connections leave through that tunnel; `shunt socks` lists them, the form has a field under "Advanced".
- Tor tunnels (Linux): `driver = "tor"` runs the system `tor` as a child of shuntd and offers it as a route (`tunnel:tor`) with a transparent TCP proxy, DNS over Tor's DNSPort, `.onion` names only through Tor, own circuits per rule, UDP and ICMP rejected. Bridges (obfs4, snowflake, meek, webtunnel, or your own lines) come with lyrebird, shipped in the release archive, the .deb (`Depends: tor`) and the installer. Tor can run through another tunnel or link (`via`).
- Android: a Tor tunnel type for the split stack and the app ("Add Tor"), tested in the emulator with Orbot (Power User Mode on, so it runs without its own VPN): TCP through Orbot's SOCKS port, names resolved through the same port (Orbot's DNSPort is random), `.onion` names work, no UDP; the tunnel card says "down" and apps on it are blocked while Orbot is not running.
- Android: Tor is built in (libtor.so from tor-android, lyrebird for snowflake/obfs4/meek bridges): own circuits per app, bootstrap bar, "New identity", bridge choice, and an emergency switch "Everything through Tor"; Orbot still works as the alternative. "Get Orbot" opens F-Droid's page when F-Droid is installed. A weekly workflow (`tor-watch`) opens an issue when Tor, tor-android or lyrebird has a new release.
- `shunt tor status|newnym` and `shunt tor-all on|off|status` (emergency switch: everything through Tor, survives restarts); the window gets a Tor form, an overview card with the bootstrap state, a "New identity" button and an "All via Tor" button. German texts included.
- Windows: `driver = "tor"` tunnels (the setup brings `tor.exe` and `lyrebird.exe` from the Tor Expert Bundle, pinned by checksum, into `tor\`): the service starts tor as its child (ends with it), apps on the Tor route go through tor's SOCKS port with their own circuits, names are resolved through Tor, no UDP. The kill switch lets tor and its transports send like the service itself. `socks = "127.0.0.1:1080"` under `[tunnel.X]` also works on Windows (TCP, names resolved in the tunnel).
- Windows: inbound protection with `[inbound] enabled = true` and `inbound = "closed"|"lan"|"open"` per network profile, as on Linux. Windows Filtering Platform filters (own sublayer above Windows Firewall) block new inbound connections; `lan` opens the listed ports for private addresses only; the tunnel adapter is never opened; DHCP, router discovery and loopback keep working. Off unless enabled.
- Windows: optional clock check (`[daemon] clock_check = true`, off by default; switch under Configure): every 10 minutes The Shunt asks a few web servers for the time through the default route and warns in the status when the clock is more than 90 seconds off.
- Tor Windows bundle: the weekly Tor watch checks the pinned Expert Bundle (checksum, GPG signature of the Tor Browser Developers key, newest version) and the lyrebird pin.
- Linux: shuntd checks every second that its firewall rules are still loaded and puts them back (with a warning in the log) when something else removed them – another VPN, a firewall tool, `nft flush ruleset`. Before, traffic left directly until the next reload (lab N01).
- Linux: a tunnel's own address is no longer reachable from other interfaces. Neighbours on the local network could ask "who has 10.166.0.12?" (ARP) and learn that this machine uses a VPN and which address, or send packets to it (CVE-2019-14899). New chain `tunnel_addr_guard` and arp table `shunt_arp`; found by the test lab (M01, M02).
- Linux: forwarded traffic (containers, VMs and devices behind this machine) now follows the default route. It used to take the main table, past the tunnel and its kill switch, also with the tunnel up (lab M06, M09).
- App firewall (`ask`/`block`): programs that start at once are held too – shuntd rescans when exec events are lost and every 250 ms while the firewall is on.
- Panic mode: one renderer for the panic, boot lockdown and the coming emergency tables (output byte-identical, golden tests). `panic_kill = true` also ends every program in a tunnel group when panic goes on (default off; via `cgroup.kill`, no extra capability).
- shuntd compares the system clock with the time web servers report through the tunnel (every 20 minutes, default route a tunnel) and warns in `shunt status` when it is more than 90 seconds off. It sets nothing, and nothing is asked in the clear.
- Linux: `daemon.tcp_timestamps = "off"` switches TCP timestamps off while shuntd runs (default keeps the system setting): direct connections no longer show a neighbour the uptime.
- Linux: ICMP timestamp, address-mask and info requests are not answered (no clock/uptime fingerprint for neighbours).

## v0.7.1-rc17

- Languages: the window, the tray menu and the notifications speak the language of the system – German now, English otherwise – and a language picked under View → Language applies to all three (the tray follows within seconds). A language is one file (`internal/i18n/lang/<code>.json`: the English text is the key, a missing translation shows the English text), so more can follow. `SHUNT_LANG=en` overrides both for a single run. Android speaks the language Android gives the app (system language, or the per-app language on Android 13+) from the same catalog, packed into the app. The Windows setup follows the language of Windows (German or English). The command line and `install.sh` are still English; so are logs, JSON output and config keys. A check in the tests lists texts that have no translation yet.
- Configure tab tidied up: "General" is split into Routing and a new "Privacy and protection" card (host name, MAC, incoming connections, network at boot in two columns, shorter explanations); a network profile is one compact card with its settings in a grid, and what the profile sets itself is marked with a coloured bar, so the few overrides stand out from "as under General". Same settings, same keys.

## v0.7.1-rc16

- Installer and .deb: when the privacy option switches the MAC on, networks you trust already (a profile with `inbound = "lan"`/`"open"` or `dhcp_hostname = "send"`, e.g. home) get `mac = "permanent"` and keep the real MAC, so router reservations at home keep working; the installer names them. Profiles that set a MAC themselves are left alone.

## v0.7.1-rc15

- Installer and .deb: the privacy option now covers the cable and the device IDs too. Saying yes (the .deb on its first install) also puts `dhcp_hostname = "none"` and `mac = "stable"` under `[daemon]` in `shunt.toml` (only keys that are not set yet), so the cable MAC, the DHCPv6 DUID and the client ID differ per network and a network's first connection is covered. An install from before is asked once, only in a terminal: an update from the app or a .deb update never changes the MAC at home unasked. At home: network profile → MAC "the real one".
- Installer: questions count as asked only with a real terminal (`/dev/tty` exists without one too, e.g. ssh without `-t`); without one the defaults apply, as before.

## v0.7.1-rc14

- Desktop window / web UI: tabs like the Android app – Overview, VPN, Apps, DNS, Ports, Configure, View. A Normal/Expert switch under View hides rules, ports, own DNS servers, multi-hop, launchers and firewall details in Normal (they keep working; a banner lists the ones in use). Narrow windows: tabs wrap, tables stack.
- Dependencies: `cilium/ebpf` v0.22.0 (GO-2026-6238, reachable through the start protection).
- Open ports and DNS blocks per app (Linux): shuntd lists the listening sockets and names their program by its cgroup (`shunt ports`, Ports tab), with where each can be reached from (this machine, the network, a tunnel). The DNS filter names the program behind each blocked query (`shunt blocks`, Apps → "Who asks for blocked names").
- Inbound protection (Linux): `[inbound] enabled = true` closes incoming connections on networks you have not trusted (answers, DHCP, neighbour discovery and ICMP errors still pass). A `[[network]]` profile can say `inbound = "lan"` (the ports in `inbound_allow` / `inbound.allow` from private addresses) or `"open"`; each tunnel too (closed unless it says otherwise). On an unknown network the status asks whether to trust it. `shunt inbound`, settings under Configure → General, per network and per tunnel. Off by default (on a server it would close SSH).
- MAC address per network (Linux, NetworkManager): `mac = "random" | "stable" | "permanent"` under `[daemon]`, per network profile as well (e.g. the real one at home); also in Configure → General and per profile. Wi-Fi and cable. With random or stable the device's own IDs leave DHCP and IPv6 too: the DHCPv6 DUID was the same on every network (derived from the machine ID), now it follows the MAC (random) or the profile (stable); the DHCPv4 client ID follows the MAC; IPv6 addresses use stable-privacy instead of EUI-64 (MAC inside). A new MAC applies from the next connection, a connection in use is not cut. Off unless set.
- No host name in DHCP now covers a network's first connection on NetworkManager 1.52+: the defaults said `false`, which these versions ignore (they read a number), so a newly joined network still got the host name until The Shunt had set the profile. Now `0`; `install.sh` and the .deb fix the file they wrote earlier (`90-shunt-privacy.conf`).
- The network privacy settings never change a profile while it connects (NetworkManager 1.54 then never finishes DHCP), and reach NetworkManager at boot too (it may not answer yet when shuntd starts). A connection that already runs with the defaults is not reapplied (that restarted DHCP for nothing).
- Linux: with a tunnel as default route, IPv6 neighbour discovery (router and neighbour solicitations, neighbour advertisements) got the tunnel mark and was dropped, so the local network gave no IPv6 to apps that go direct. It now takes the main table, as DHCP does (and as the boot lockdown already allowed).

## v0.7.1-rc13

- Windows: the kill switch moved from Windows Firewall rules to the Windows Filtering Platform (new package `internal/winsplit/wfp`, derived from wireguard-windows, MIT). Windows' own allow rules (core networking DNS, push notifications, store apps; 124 on a fresh Windows 11) punched through the old "block outbound" policy, so DNS, push and telemetry left the network while the service was stopped, after a crash and at boot. The new filters sit in a sublayer above the firewall and permit only the service, the Shunt adapter, loopback, DHCP/NDP and private local networks (not their DNS); DNS goes only to The Shunt. They are persistent: they stay while the service is stopped, after a crash and across reboots. Measured in the test lab: 24 of 27 Windows tests pass (7 before); stop, crash, reboot, IPv6, TunnelCrack LocalNet and push connections no longer leak.
- Windows: the kill switch is **on by default** (`[daemon] kill_switch = false` turns it off). Only turning it off, uninstalling or `shuntd-win killswitch-off` (emergency, as Administrator) lift it; stopping the service or shutting Windows down no longer does. The firewall rules of the old kill switch are removed at the next start.
- Linux: answers to connections that came in through a tunnel (SYN-ACK, RST, ICMP, UDP replies) leave through that tunnel. They took the main routing table and showed the tunnel address on the local network.
- DNS filter lists are downloaded the way apps without a rule go, DNS included. Linux asked the name on the local network (the lookup had no route mark); Windows downloaded them straight over the physical network.
- No host name in DHCP (Linux, NetworkManager): `dhcp_hostname = "none"` under `[daemon]`, per network profile `"send"` (e.g. at home); also in Configure → General and per profile. The Shunt sets NetworkManager's profiles itself, because NetworkManager has no working global switch for it (1.46 none, 1.54 ignores the default for unset profiles). Off unless set.
- Captive portal check: the same request as NetworkManager's own check (no Go User-Agent, no gzip), so a network cannot tell The Shunt apart.
- .deb: writes the network privacy settings `install.sh` offers (own MAC per Wi-Fi, IPv6 privacy addresses), once; removing the package removes them.
- App rules list the menu entries that start one of their apps outside the rule's route ("start in the route from the menu"): an app rule catches a program only after it started, so its first connection could go the old way.
- Android docs: without "Block connections without VPN" Android itself lets a little past the VPN (DNS while it starts, sockets opened before it); with always-on and the block nothing of an app got past in the lab.

## v0.7.1-rc12

- Update button for source builds: a build made from source (`src-<sha>`) compares commits, so the app never offered to install the newest release itself and only showed the copy-command fallback. The update info now carries the release tag that "Update" installs (`internal/update`).
- Android: first start shows what the VPN service can see (installed apps, destinations and DNS names of the routed apps, keys) and what happens with it (nothing leaves the phone; GitHub for filter lists and api.ipify.org for the leak test, only when used), with Accept and Decline. Nothing runs before Accept. A "Privacy" section on the Status tab links to the policy.
- Website and privacy policy (English and German) and a legal notice on GitHub Pages: https://bob-nixkoenner.github.io/The_Shunt/

## v0.7.1-rc11

- Windows: launchers and "Start an app", as on Linux. A launcher is a Start menu entry (folder "The Shunt Launchers") that starts a program with extra arguments in a route; existing Firefox profiles get a launcher each. Chrome, Brave, Edge, Vivaldi and Opera launchers get a new profile folder of their own in `%USERPROFILE%\ShuntProfiles`; existing profiles of these browsers cannot be shared with a launcher on Windows (the browser binds cookies and saved passwords to its data folder: a second folder cannot read them and the browser deletes them from the profile, tested with Brave).
- Windows: `shunt-desktop.exe run --via ROUTE -- PROGRAM ARGS` starts the program suspended, the service puts it into a job object of the route and only then lets it run; its children inherit the job, like a cgroup on Linux. The route wins over program rules (destination rules still come first), a route that does not exist blocks. Jobs survive a service restart (`state\jobs.json`). New service endpoint `POST /v1/run` (`pid`, `route`), `GET /v1/procs` lists processes and their route (launchers show "running via ...").
- Uninstall removes the user's launcher shortcuts, never `ShuntProfiles`.
- WireGuard through WireGuard (multi-hop, `via` on a WireGuard tunnel) in the userspace core: Android ("through" on the tunnel card, now for WireGuard too) and Windows. The inner tunnel's socket lives in the carrier's netstack. Tested with a server reachable only inside the carrier (Go test and emulator).
- Android: network profiles: apps without a rule can take another route on Wi-Fi or on mobile data ("Where traffic goes"). By network name (SSID) is not in yet.
- Android: fixed: the app never noticed a change between Wi-Fi and mobile data. It watched its own default network, which is the VPN itself, so tunnels were not re-opened on the new network and Android was not told the new underlying network. It now watches the real networks. Emulator test extended (DoH, `link:` routes over Wi-Fi and mobile data); 24 of 24 checks pass.
- Android: routes `link:wifi` and `link:mobile` (direct, but only over that kind of network; blocked on the other) in the route pickers; the app tells the core which kind of network it is on (also the base for network profiles). Public DoH endpoints and Firefox's canary domain get NXDOMAIN, as on the desktop.
- Windows: fixed a DNS leak. With "smart multi-homed name resolution" Windows sent every query also to the DNS server of the real network (the router, on-link, so past every route), even when the app's traffic went through a tunnel. Windows Firewall now blocks port 53 for the DNS client service except towards The Shunt's adapter ("Shunt DNS" rules, removed when the service is stopped on purpose; after a crash names resolve again once the service is back). Tested in the VM with pktmon: 10 of 10 queries through the tunnel, none to the router (before: every one to both).
- Windows: LLMNR, mDNS (DNS client) and NetBIOS name queries (UDP 5355/5353/137) are blocked by the same guard: Windows broadcast names it could not resolve (typos, bare host names, WPAD) to the whole local network. Measured in the VM: 72/189/108 packets without the rules, 0 with them.
- Windows and Android: Firefox's canary domain `use-application-dns.net` gets NXDOMAIN (Firefox then keeps its DoH off), and on Windows the well-known public DoH endpoints too unless `dns.allow_doh` is set, as on Linux. The list moved to `internal/doh`, shared with the Linux DNS proxy.
- Windows: after sleep or hibernation the tunnels start new sessions at once (power event of the service). Go's clock on Windows does not count the sleep, so WireGuard took its keys for fresh while the server had dropped them, and traffic stalled for 15-30 s (reproduced by freezing the VM for 4 minutes; the VM itself cannot sleep, so the power event is untested there).
- Windows setup: starts the tray as the user, never elevated (the "Start The Shunt" checkbox ran it as administrator before, and with it every app it started), and also after a silent install or update (hidden in the tray).
- Windows: the direct route asks the DNS server the network hands out (DHCP), as on Linux, when `dns.direct` is not set (was 1.1.1.1): names only the router knows (fritz.box, the NAS) keep working. Followed on every network change.

## v0.7.1-rc10

- DNS filter: HaGeZi's DNS blocklists (https://github.com/hagezi/dns-blocklists, GPL-3.0, thank you) join RPiList as a source. A list is written `hagezi:<file>` (`hagezi:pro` is `adblock/pro.txt` there; the adblock format also blocks subdomains). New defaults (in `dnslists/defaults.toml`, page `docs/DNS-LISTS.md`): `low` = Multi LIGHT + Threat Intelligence mini (instead of easylist) and the RPiList phishing/malware lists, `normal` adds Multi PRO, `paranoid` adds Multi PRO++. Only configs without a `[dns_filter]` section get the new defaults; an existing section is left as it is. The DNS filter tab lists the HaGeZi lists (all-round, threats/scams/pop-ups, Windows) with their sizes.
- Android: the filter tab offers the HaGeZi lists (all-round with the mobile-sized "pro mini", threats and scams, trackers built into Samsung, Xiaomi, Huawei, OPPO/Realme, Vivo, Amazon and TikTok). New installs start with Multi PRO mini and the RPiList phishing list; settings of existing installs keep their lists.
- New screenshots in the README, `test/mockd` (fake daemon with invented data to take them).

## v0.7.1-rc9

- Linux: "Install update" shows how far the installer got (step n/7 and what runs now), says when it is done, and shows the reason and the log path when it fails. Before it stayed on "Installing..." for 10 minutes whatever happened. The installer prints `SHUNT-RESULT ok|failed` for this (when started with `SHUNT_YES=1`), the app reads `update.log` and checks that the installer still runs. An update running while the window restarts is picked up again.
- Linux: fixed the installer's dry run failing with `unsafe identifier` when the update was started from the autostarted tray app (its cgroup path contains `\x2d`). `shuntd check` now renders for the service's cgroup instead of the caller's.
- Tray (Linux, Windows): the icon shows the number of active tunnels (connected, or idle and connecting on demand) as a badge.
- Android: the status bar icon shows the number of active tunnels; refreshed on every status change and every 10 minutes from the existing watchdog timer.
- Android: the Apps tab keeps the app list and icons for the process (cleared when an app is installed or removed) instead of asking the package manager and redrawing every icon on each visit; the Filter tab counts list sizes only when a file changed and stops polling once all enabled lists are downloaded (it re-read all lists every 5 s before).

## v0.7.1-rc8

- Android: target and compile SDK 36 (Google Play requires it for new apps). Native libraries (Go core, OpenVPN) are built with 16 KB page alignment (Play requirement, also needed on Android 15+ devices with 16 KB pages).
- Android: versionCode now includes the rc number (`(major*10000+minor*100+patch)*100+rc`, 99 without rc), so every upload to Google Play gets a higher code. rc7 and older had 701 for all builds; newer builds are higher and install over them.
- Build: Android Gradle Plugin 8.10.1.

## v0.7.1-rc7

- Android: two flavors. `github` is the APK as before. `play` is for Google Play: no `REQUEST_INSTALL_PACKAGES`, and the update section only tells that a newer version exists and opens the Play page (no download or install). The release now also carries `shunt-<tag>-play.aab` (signed with the release key as upload key; listed in SHA256SUMS). Local debug APK path: `app/build/outputs/apk/github/debug/app-github-debug.apk`.

## v0.7.1-rc6

- Android: tunnels on demand (Tunnels tab, "Battery", on by default). A WireGuard tunnel no app uses is closed after 3 minutes (no keepalives, no radio wakeups) and made again on the first connection of an app on its route; the tunnel card shows "asleep". Tunnels an OpenVPN tunnel runs through (multi-hop) stay up. Turning it off wakes everything. Desktop: not yet.
- Android: DNS servers (Tunnels tab). A query to the tunnel's DNS that gets no answer within 2 s is asked of the next server; the one that answered is asked first for 5 minutes. Default list 1.1.1.1 and 8.8.8.8, own servers can be added and removed; "Ignore the DNS of the tunnels" uses only that list (Tailscale's resolver stays). The tunnel health probe tries the same list, so a dead DNS line in a config no longer marks the tunnel as down.

## v0.7.1-rc5

- DNS: `dns.fallback = "<upstream name>"` adds a second server (e.g. 8.8.8.8) to every route whose servers are public addresses; private resolvers are never replaced. A UDP query without an answer is sent once more after 1.5 s (one lost packet no longer costs the whole 4 s timeout).
- Tray: "DNS for … does not work" is only shown after the failure lasted a minute (a lossy tunnel made it flicker for seconds at a time); the window still shows it at once.

## v0.7.1-rc4

- Linux: "Install update" shows the reason when the installer cannot start (no polkit agent, password prompt cancelled) instead of staying on "Working…". Tested in the Ubuntu VM: v0.7.0 to v0.7.1-rc3 with the button.
- Windows: the update check and the "Install update" button are on (they were switched off in the app on Windows).
- UI: the button stays on "Installing…" until the update is done.

## v0.7.1-rc3

- Android: the APK is signed with a fixed key (CI secrets `SHUNT_KEYSTORE_B64`, `SHUNT_KEYSTORE_PASSWORD`) instead of a random debug key per build, so a new version installs over the old one. Builds before rc3 have other keys: uninstall once (and remove the old entry under Settings > VPN).
- Android: importing a config from a cloud provider (e.g. Nextcloud) crashed with `NetworkOnMainThreadException`; the file is now read off the main thread and read errors are shown instead of crashing.
- Android: "Update" section on the status screen: press Check, then Download and install. Only asks GitHub on that press. The APK is installed only if SHA256SUMS carries the release key's signature (verified in the Go core, `internal/update/verify.go`) and the APK matches its hash. Needs "Install unknown apps" once; Android asks to confirm each update.
- Linux/Windows: "Install update" button in the update bar (instead of only a command). Linux: runs the installer after a polkit password prompt (log: `~/.config/the-shunt/update.log`); Windows: downloads the setup, checks the signed checksum list and the file's hash, starts it with the UAC prompt. Source builds keep the command.

## v0.7.1-rc2

- Windows: own window (WebView2) instead of an Edge app window, fixed UI port 47615, tray icon clicks and menu work (the tray's message loop was missing), "Restart service and app" keeps the app, setup option "Start the tray at login" (on by default), https links open in the default browser.
- DNS filter: defaults per OS (Windows telemetry lists in `normal` on Windows only; no phone/TV lists), lists are stored once in the lowest level and deduplicated by URL, "Tidy lists" button, local lists (`file:/path/to/list.txt`).
- Launchers: Chromium family (Chrome, Chromium, Brave, Vivaldi, Opera, Opera GX, Edge): existing profiles are found and get a launcher each (own data folder in `~/ShuntProfiles` that links to the profile), new profiles get their own folder.
- Snap browsers that refuse a pre-placed cgroup (Brave, Vivaldi, Opera GX: "is not a snap cgroup") now start: `shunt run` starts them as they are and shuntd moves them into the route as soon as they have become the app (`POST /v1/adopt`, own processes only, only ones in no route yet).
- Rules: hint when an address/domain/port rule does not reach apps started in a route, one click to change.
- UI: folded sections, theme and graph range are kept in the user's config folder (`shunt/ui-state.json`) as well, so they survive a restart even when the page address changes.
- UI: no longer breaks while no tunnel exists. Test builds (`-next`, `-wgui…`) never show an update warning.
- DNS: a UDP query that the (per conntrack entry) nat redirect sent to another route's listener is answered for the route its packet was marked for (`SO_RCVMARK`, Linux 6.1+; older kernels keep the old behaviour). The mark is no longer overwritten on loopback (`mark_in`). Found and tested with two programs using the same source port within 30 s.
- Release: Debian packages `the-shunt` (amd64, arm64) and `the-shunt-desktop` (amd64), CycloneDX SBOM.

## v0.7.1-rc1

**Pre-release: new overview with traffic and block graphs, an Apps tab, the DNS filter on Windows, and
Android updates.** Tested on Linux (Ubuntu VM), Android (emulator) and Windows 11 (VM); not yet on a
real Windows laptop.

- **Android: "Disguise on foreign Wi-Fi" removed.** An app cannot set the MAC address, and the device
  name only with `adb shell pm grant … WRITE_SECURE_SETTINGS`, which no normal user does; the name is
  not what the DHCP host name is made from on current Android either. The permission is gone from
  the manifest. For foreign Wi-Fi use the system's own settings (per network: *Privacy → Use
  randomized MAC*).
- **Light/dark switch in the web UI** (Configure → General → Appearance: follow the system / light /
  dark), kept per browser.
- **Fewer DNS filter lists:** the LG TV and Samsung lists are no longer offered or in the defaults,
  Windows' telemetry lists only on Windows. Lists that are in your config stay and show up under
  "Other" so you can remove them.
- **Android: rename tunnels** (Tunnels → Rename, with the VPN off): routes of apps, the default
  route, tunnels going through it and the traffic counts follow the new name.
- **Android: dark mode switch** (Status → Appearance: System / Light / Dark).
- **Android: DNS filter lists as on the desktop**: 26 RPiList lists in groups with their size, big
  lists (15 MB and more) are asked about before they are switched on. Windows and Office telemetry
  and TV lists are not offered on the phone.
- **Android: traffic and blocks graph** on the status screen (1 h / 24 h / 7 d / 30 d), blocked
  today / this month, and a history line on every tunnel card.
- **UI: new "Apps" tab** with Menu apps (Programs on Windows), "Start an app" and "Where traffic
  goes". Launchers show up there only when Firefox is installed (or launchers exist already).
  Each menu app has its own **DNS filter level** (off/low/normal/paranoid), stored as a rule
  without a route. The tab is remembered in the address (`#apps`).
- **Overview: traffic and blocks.** Graph of tunnel traffic (down/up) and DNS blocks with a
  1 h / 24 h / 7 d / 30 d switch, tiles for "blocked today / this month", and a small history
  line on every tunnel card. The daemon keeps 5-minute counters for 35 days next to the traffic
  totals (`GET /v1/history`); direct traffic is not measured. Linux first.
- **Leak test** runs by itself a few seconds after a tunnel comes up or goes down (switch in the
  card, on by default); the last verdict is shown as a pill in the header.
- **Rules** on the overview show the first four, the rest is under Configure.
- **Windows: the DNS filter works** (before, the lists were saved but ignored and the status showed
  nothing). The service downloads the lists of `[dns_filter] default` and answers blocked names
  with NXDOMAIN; the DNS filter tab shows lists, counters and the last blocked names. Levels per
  rule, tunnel or network are still Linux/Android only (the service warns).

## v0.7.0

**The first release after the release candidates: Linux, Android and Windows (beta).** Same
code as v0.7.0-rc11; the details of each step are in the rc sections below.

- **Tunnels:** WireGuard, OpenVPN (also as second hop), Tailscale/Headscale; rename with
  `shunt rename`; one "Add a tunnel" tile in the UI.
- **Routing:** per app, per rule (domain, CIDR, port), per network (Wi-Fi name, cable, mobile
  data), app firewall, sticky routes, panic button, timed pass, kill switch.
- **DNS filter:** blocklists inside The Shunt (RPiList lists, AdGuard/Pi-hole/hosts formats),
  pasted as whole blocks, grouped like the RPiList page, allowlists, three levels that build on
  each other, per app, tunnel and network.
- **Platforms:** Linux (installer for Debian/Ubuntu, Arch, Fedora; signed releases), Android
  app (APK), Windows (setup.exe and ZIP, beta).
- **UI:** foldable tiles, long lists scroll, health, statistics, leak test.

## v0.7.0-rc11

**Installer fix.** GitHub lists releases as text ("rc9" before "rc10"), so the installer took
the wrong one as "newest", called it outdated and built from source. It now looks through the
recent releases for the one that is exactly the current code. Nothing else changed since rc10.

## v0.7.0-rc10

**DNS filter: lists grouped like on the RPiList page** (ads, malware, phishing and scam, fake
shops, domain squatting, tracking, youth protection, other; your own URLs sit under "Other"),
and more lists in the defaults: low = easylist, normal adds Phishing-Angriffe and malware,
paranoid adds crypto, spam.mails, notserious, Fake-Science, the telemetry lists and
SupportingRussia. Everything else of rc9 is unchanged; the repository's default branch is now
`main`, so the installer from the README installs the release.

## v0.7.0-rc9

**UI: foldable tiles, one "Add a tunnel" tile; DNS filter: list blocks, allowlists, levels
that build on each other; `shunt rename`.**

**Foldable tiles, long lists scroll.** Tiles on Overview, Configure (tunnels, networks)
and DNS filter fold with a click on the heading (remembered per browser). Leak test, rules,
DNS, menu apps, statistics and recently blocked show at most 5 rows (lists per level: 10),
the rest scrolls. Firefox profiles in Launchers are folded by default. "Start an app" and
"Where traffic goes" moved to the bottom of Overview. WireGuard/OpenVPN and
Tailscale/Headscale are one "Add a tunnel" tile with two tabs.

**Update check per release type.** Settings: ask GitHub for releases, pre-releases (rc), both
or neither (neither = no requests).

**DNS filter: levels build on each other.** A list in `low` is also in `normal` and
`paranoid`, a list in `normal` also in `paranoid` (the daemon merges the levels, the UI ticks
the higher boxes for you and unticking clears the lower ones).

**DNS filter: paste whole list blocks, allowlists.** The UI takes a block of URLs at once
(one per line; Pi-hole adlist exports and the RPiList copy block work, comments and
non-https lines are skipped, duplicates removed) and puts them into a chosen level.
AdGuard Home lists were already understood (`||name^`). New `dns_filter.allow_lists`:
lists of names that are never blocked (hosts, plain names, `||name^`, `@@||name^`),
downloaded and refreshed like blocklists.

**Rename tunnels.** `shunt rename OLD NEW` (API: `POST /v1/tunnels/{name}/rename`)
renames a tunnel: its files, the default route, networks, rules, second hops and stored
app-firewall answers follow; the user's menu launchers are re-pointed by the CLI. The
tunnel restarts under the new interface name.

## v0.7.0-rc8

**Same content as rc7 (Tailscale/Headscale tunnels, launcher start button), now with the
Windows ZIP and `setup.exe` again.** The release pipeline builds the Windows files only while
the repository variable `BUILD_WINDOWS` is `true` (a switch to leave them out of a release).

## v0.7.0-rc7

**Tailscale / Headscale tunnels on Linux and Windows, a start button for launchers.**

- **Tailscale/Headscale tunnels (new).** A tunnel file `NAME.ts` (`login_server`,
  `auth_key`, `hostname`, optional `exit_node`) next to the WireGuard and OpenVPN files,
  `driver = "tailscale"`. Without an exit node only the tailnet (100.64.0.0/10) is
  reachable, with one everything routed into the tunnel leaves through that node (IPv4
  only). Import the `.ts` file in the window like any other config.
  - **Linux:** Shunt starts its own `tailscaled` in a private network namespace (tailscaled
    and `tailscale` must be installed), so its routes and rules never touch the host. Kill
    switch, panic and "this machine is no router" hold like for the other tunnels.
    Integration test: `test/integration/tailscale.sh` (needs headscale).
  - **Windows:** Tailscale's own userspace client (tsnet) runs inside the service: no
    adapter, no routes. Traffic outside the tailnet is refused unless the exit node is
    online, so nothing can leave through the normal network by accident.
  - Not on Android yet. The Windows build now needs Go 1.26.4 (tailscale.com v1.100.0).
- **Launchers: start button and route check.** Every launcher in the window has a "Start"
  button and shows whether the program runs, and with which route. If it already runs with
  another route (started from the normal menu entry, or as default browser), you are
  warned before a second start, which would usually join that copy and keep its route.

## v0.7.0-rc6

**Windows (beta) joins Linux and Android; the release pipeline now builds the APK and the
Windows ZIP.**

- **Windows (new): service, window and installer.** `shuntd-win` runs as a Windows
  service (wintun adapter + the Android/WireGuard core) and serves the same `/v1` API as
  the Linux daemon over a Unix socket, so the CLI-style API and the web UI work
  unchanged. It reads the same `shunt.toml` (in `C:\ProgramData\Shunt`; the window edits
  it, with checks, backup and live rule changes). Per-program routes match the program's
  file name (`app = ["firefox"]`) or path (`exe:C:\\Tools\\x.exe`), plus rules by address,
  port and domain, panic, pass, leak test and traffic statistics. `shunt-desktop.exe`
  gives a tray icon, toast notifications, autostart and a window (Edge in app mode).
  Optional **kill switch** (`[daemon] kill_switch = true`): Windows Firewall blocks
  everything that bypasses The Shunt, also while the service is down after a crash.
  Install with `packaging/windows` (`build.sh` makes the ZIP, `install.ps1` installs).
  `link:wifi|ethernet|mobile` routes work there too. Not yet on Windows: OpenVPN, groups,
  DNS filter, app firewall.
- **Release assets**: the pipeline builds the Android APK (`shunt-<tag>-android.apk`, debug
  signed) and the Windows installer ZIP (`the-shunt-windows-amd64.zip`) next to the Linux
  tarballs; both are in the signed `SHA256SUMS`.

## v0.7.0-rc5

**Android: OpenVPN tunnels, multi-hop and disguise on foreign Wi-Fi – plus fixes from the
VM tests (Ubuntu 26.04, CachyOS).**

- **Android: OpenVPN tunnels** next to WireGuard (import a `.ovpn` file or a QR code);
  OpenVPN runs behind the app's own TUN, per app like every other tunnel.
- **Android: `via` (multi-hop)**: an OpenVPN tunnel can run through a WireGuard tunnel.
- **Android: disguise on foreign Wi-Fi** (random device name).
- **Stopping shuntd keeps direct traffic working, DNS included.** Tunnels and the
  login browser stay blocked (their DNS too, fails closed), but direct programs now
  resolve names through the system resolver while shuntd is down. Before, every name
  lookup failed and the whole Internet looked gone.
- **Installer: restart instead of logging out** after being added to the `shunt` group;
  on KDE (and other desktops whose user services keep running) logging out was not
  enough. The hint only appears when the user is new in the group.
- **No DNS warning for Wi-Fi or mobile data that isn't there** (`link:wifi`,
  `link:mobile` without a connection or without the hardware).
- **Android app looks like the desktop UI**: same colours (dark and light), header with
  state and PANIC, sections, tunnel cards, route colours, leak test on the page, own
  "Filter" tab whose list names open their source and show how many names they hold.
- **Android: steadier VPN** (ideas from Rethink DNS): Android is told which real network
  carries the VPN (apps see Wi-Fi vs. mobile data), network changes are settled for a
  second before WireGuard reconnects, a status notification (foreground service, with
  Panic and Stop) keeps Android from ending the VPN, and a warning shows when Android's
  "Private DNS" is on (it bypasses the VPN's DNS and the filter).
- **`shunt remove NAME`** deletes a tunnel and its imported files (refused while the
  default route, a rule or another tunnel's `via` uses it).

## v0.7.0-rc4

**Installer for Arch and Fedora, tunnel health, traffic statistics, panic button and
timed pass – and the first Android app (preview).**

Installing: run the steps one by one (see README); to test a branch use
`sudo SHUNT_REF=<branch> bash install.sh --from-source`.

- **Tunnel health**: every tunnel is judged from handshake age, byte counters and a DNS
  probe through the tunnel (latency). `shunt status` shows e.g. `up/kernel ok 23ms`, the
  web UI state, latency and loss per tunnel. A tunnel without answers is re-resolved
  (DDNS) and re-created right away. Probes only run for tunnels in use.
- **Traffic statistics** per tunnel and for all together: this month, last month, total.
  Only sums, no connection records (`/var/lib/shunt/stats.json`, written at most every
  5 minutes). `shunt status` prints a TRAFFIC table, the web UI shows it per tunnel.
- **Panic button and a timed pass**: `shunt pass 1-60|off` lets everything go direct –
  past tunnels, blocks and the DNS filter – for at most an hour and ends by itself; the
  web UI shows a countdown and a red "PASS – unprotected" state. Needs the admin
  password, like lifting panic. Panic always wins.
- **Android app (preview, debug build, not in this release's files)**: one VPN, several
  WireGuard tunnels at the same time, a route per app (direct, block or a tunnel), DNS
  per route, DNS filter, tunnel health, traffic, panic tile, timed pass, leak test, and a
  warning when Android's own kill switch (always-on + block without VPN) is off. The core
  also does destination rules (domain, CIDR, port; names resolved over the rule's route)
  and network profiles (Wi-Fi name or mobile data → default route); the app screens for
  them follow. Details: `docs/ANDROID.md`.
- **Windows prototype** `shunt-win-proto` (wintun, route per program): builds, never run
  on Windows yet – `docs/WINDOWS.md`.
- **Tests**: `test/farm.sh` runs every CI check spread over machines reachable by SSH;
  the integration test no longer depends on being started from a terminal.

**Installer: Arch and Fedora, signed releases, dry run, full log.**

- **Arch Linux** (Manjaro, EndeavourOS) **and Fedora**: the installer uses pacman or dnf
  instead of apt (same packages, distribution names). pacman runs without `-Sy` (no
  partial upgrade); if the package database is too old it says to run `pacman -Syu`.
- **Signed releases**: the release workflow signs `SHA256SUMS` (`ssh-keygen -Y sign`,
  secret `SHUNT_RELEASE_KEY`, checked against the installer's key before publishing).
  The installer only installs a release whose signature is valid; unsigned releases
  (all up to v0.7.0-rc3) are built from source instead. A wrong signature stops the
  installation.
- **`--dry-run`**: checks the system and network and lists what would be installed
  (packages, release or source build, config, nsswitch, NetworkManager, service) –
  changes nothing, works without root.
- **CI checks the package names** of all three package managers (`installer-packages`:
  Arch, Fedora, Debian containers, `test/installer/packages.sh`).
- **Full log** `/var/log/shunt-install.log`: every message, question and answer, plus the
  output of every step; kept across runs (rotated at 1 MiB), ends with the exit code.

## v0.7.0-rc3

**DNS filter: blocklists inside The Shunt, like Pi-hole – per app, tunnel and network.**

- **New tab „DNS filter“**: blocked names get NXDOMAIN right in Shunt's DNS proxy and never
  reach any DNS server – handy when your own Pi-hole/AdGuard is out of reach and you have
  to go through 1.1.1.1.
- **Three levels** `low`, `normal`, `paranoid`, each with its own lists (tick boxes in the
  UI). Default: everything on `normal` = EasyList; `paranoid` adds phishing, malware,
  telemetry and crypto lists.
- **Which level applies** (most specific first): a rule for the app or group
  (`dns_filter` on a `[[rule]]`, also without route: Firefox `low`, Brave `paranoid`) →
  the tunnel (`dns_filter` on `[tunnel.x]`) → the network you are in, for direct and
  Wi-Fi/cable routes (`dns_filter` on `[[network]]`) → `dns_filter.default`.
- **Lists only load when needed**: only lists of levels that are used somewhere are
  downloaded (through the default route, resolved by Shunt itself), cached in
  `/var/cache/shunt/blocklists` and refreshed daily. Not used = not downloaded, not in
  memory. EasyList costs about 11 MB RAM, 0.4 µs per query.
- Allowlist („Never block“), "Recently blocked" with an Allow button, counters, “Update
  lists now”; `shunt status` shows the lists.
- Names routed on purpose with a domain rule and the Wi-Fi login browser are never filtered.
- Lists: [RPiList/specials](https://github.com/RPiList/specials/tree/master/Blocklisten) –
  thank you to the RPiList project. Own lists: any https URL (hosts, domain list or
  `||name^`).
- **Fix: no false “Update available”** for source builds that are newer than GitHub's
  newest commit (local commits, or a branch ahead of it). The check now asks GitHub how
  the build relates to the newest commit; only “behind” (or diverged) is an update.
- The systemd unit gets `CacheDirectory=shunt` (update with the installer); older units
  keep the lists in `/etc/shunt/blocklists`.

## v0.7.0-rc2

**Wi-Fi vs. cable, DNS per network, Firefox profiles everywhere, and security fixes from
a code review.**

- **Leak test without password**: the daemon starts the probes right inside each route
  (before, the CLI/UI moved them there and, with a tunnel as default route, every route
  asked for the password). Wi-Fi/cable routes are judged by their own rules (same IP as
  direct is expected, not a leak).
- **App firewall**: the block rule of a held program that ended without going online is
  removed with it; holding and releasing are logged.
- **Under the hood – ready for other platforms**: the daemon talks to the operating system
  only through one interface (`daemon.Backend`, Linux: cgroups/nftables/netlink).
  Everything but the Linux tray builds for Windows and macOS, checked in CI – the base for
  Windows and Android versions.

- **New: routes per connection** – `link:wifi`, `link:ethernet`, `link:mobile`. With Wi-Fi
  and cable plugged in, one program can go over the Wi-Fi and another over the cable
  (rules, `shunt run --via link:wifi`, firewall answers, and `via = "link:wifi"` for a
  tunnel). Not connected → its traffic is blocked, it never takes the other connection.
  DNS goes to the server that connection got (or `dns.direct`). Interfaces are found
  automatically and followed when they change.
- **Fix: a fresh tunnel table got its routes before the kill switch route**; misses could
  fall through to the main table for a moment. One failing route no longer keeps the
  others out.
- **Wi-Fi login pages with your own DNS**: the login browser (`shunt captive`, tray) now
  resolves through the Wi-Fi's own DNS server instead of `dns.direct` – guest Wi-Fis often
  block other DNS servers until you log in, or use names only they know. Only that
  browser; everything else keeps its DNS. While a login page is detected it needs no
  password, otherwise it does (it leaves the default route).
- **Fix: saving the config failed right after plugging in a cable** ("table 5525 route
  0.0.0.0/0: network is unreachable"). Copying the Wi-Fi/cable/LAN routes into Shunt's
  tables fails while an interface is still coming up; that failed the whole reload.
  Those routes are retried every 5 s now (the table blocks meanwhile, nothing leaks).
- **Fix: stalling TLS handshakes and downloads through some tunnels** (MSS clamping).
  Programs announce their TCP segment size for the physical connection (1460) before
  Shunt moves them into a tunnel (MTU 1420). Servers then sent packets too big for the
  tunnel; where the "fragmentation needed" reply gets lost, connections hung – small
  things like ping worked. TCP connections into a tunnel now announce what fits.
- **Fix: UDP inherited the route of an earlier flow with the same ports.** A program
  sending from a source port another program's UDP flow just used (same destination)
  took that flow's route – seen as a sporadic "LEAK" of the block route in the leak
  test, and usable to leave a tunnel or block. Only TCP keeps its connection's route
  now; UDP is classified by its program on every packet.
- **Firefox profiles found wherever Firefox keeps them**: newer Firefox (`~/.config/mozilla`),
  deb/ESR (`~/.mozilla`), Ubuntu's snap, flatpak, Windows (`%APPDATA%`) and macOS – and the
  profiles of Firefox's newer profile manager, whose names are only in its database
  (read with a small built-in reader, no SQLite library). Profile launchers now start
  the profile by folder (`--profile`), so they work for those profiles too.
- **Switch tunnels off without deleting them**: `disabled = true` (Configure → Tunnels →
  “switched on”). Files, password and rules stay; the tunnel is not connected and its
  apps are blocked (never sent another way). The tray doesn't warn about it.
- **DNS per network profile**: `dns_direct` in a `[[network]]` (Configure → Networks →
  “DNS direct”): e.g. the Pi-hole at home, 1.1.1.1 on a guest Wi-Fi, or `"system"` for
  the network's own DNS server. Applies to `direct` and the Wi-Fi/cable routes.
- **Fix: `allow_lan` skipped the LAN of the cable/Wi-Fi interfaces** once link routes
  existed (they were taken for tunnel interfaces).

- **Fix: held and default-route programs could move themselves to `direct`.** A program
  held by the app firewall, or running on a tunnel default route, could ask the daemon to
  start it in another route without the password. Now that counts as leaving a route:
  with a tunnel as default route, `shunt run --via direct …` asks for the password.
- **Fix: a blocked program could forget its own block** (`shunt firewall forget`) without
  the password; now the same rule as for answering applies.
- **Fix: held programs had network for a moment on every reload** (and for good if the
  reload failed halfway); their rules now come with the new ruleset in one transaction.
- **Fix: a network profile switch that failed was never retried** – the previous
  profile's default route stayed (e.g. `direct` from home on a café Wi-Fi). Retried every
  5 s now.
- **Fix: after editing rules, addresses of an old domain rule could land in another
  rule** (up to 2 h, until they expired). They are only kept when the rule's domains are
  unchanged.

## v0.7.0-rc1

**App firewall, sticky routes, rule priorities and rules per network.**

- **Rule order changed – nothing overrides “block”**: programs started in the block route
  come first, then rules marked `override_explicit = true`, then programs started in a
  route on purpose (`shunt run --via`, menu entries, firewall answers), then all other
  rules, then the default route. Before, a rule like `192.168.1.0/24 → direct` let even
  `shunt run --via block` into the LAN and took tunnelled apps past their tunnel.
  **Check your rules**: a rule that should also apply to apps started in a tunnel needs
  `override_explicit = true` (checkbox “also for apps started in a route”).
- **Rules per network profile**: `network = ["home"]` on a rule (checkboxes in the rule
  editor) – a home-LAN rule no longer matches a foreign Wi-Fi with the same addresses.
  Applied again on every network change.
- **Sticky routes survive a restart of the service**: processes already in Shunt groups
  are adopted again.
- **Update banner** no longer says “update available” after an update when only the app
  was not restarted; it says so instead (“this window still runs …”).
- **App firewall** (`[firewall] mode = "ask"` or Configure → App firewall, presets
  Paranoid / Normal / Off, per network profile): a program of your desktop session
  without a rule is held when it first goes online – nothing gets out – and the window
  asks which way it may go (tunnel, direct, block; remembered by default). No answer
  within 30 s → default route (`ask`), or blocked until you decide (`block`). Terminal
  programs take the terminal's route unless `ask_terminal = true`; system services are
  never held. CLI: `shunt pending`, `shunt allow`, `shunt firewall apps|forget`.
- **Fix: Brave/Chrome left their route under COSMIC.** The desktop moves started apps
  into systemd scopes of their own, and Chromium-based browsers move themselves once
  more – out of Shunt's group, onto the default route. Shunt now remembers every
  process it placed (with its children) and moves it back within 0.1 s.
- **Wi-Fi login pages are detected**: after every network change shuntd checks for a
  captive portal (hotel, train, company guest Wi-Fi). The tray turns yellow, a
  notification comes, and the window asks whether to open the login page in a
  throwaway browser that goes past the tunnels. When you are logged in, the tunnels
  connect by themselves. `shunt status` says so too. Off with
  `[daemon] captive_check = false` (the check asks nmcheck.gnome.org over plain HTTP).
- **Provider .ovpn files import as they are**: DNS scripts and other lines Shunt does not
  run (`script-security`, `up`, `down`, plugins …) are commented out with a note instead
  of refusing the file; Windows-only options (`block-outside-dns`, …) no longer stop
  openvpn on Linux.
- **Installer** checks the connection to GitHub first (20 s) instead of hanging silently;
  with The Shunt active it offers to run itself past the tunnels.
- **Local network past the tunnel** (`allow_lan = true` per tunnel, checkbox in Configure):
  apps in that tunnel still reach printer, NAS and router of the network you are in;
  only directly attached private networks, everything else stays in the tunnel.
- Leak test easier to read (one card per route, long IPv6 resolvers wrap).

## v0.6.0

**OpenVPN, multi-hop, network profiles – and the fixes from the first real-world test.**

### New
- **OpenVPN tunnels** (`driver = "openvpn"`): import a `.ovpn` in the app or with
  `shunt import file.ovpn`; username/password are stored in a 0600 file. Shunt runs
  openvpn itself without scripts; anything in a `.ovpn` that would start programs,
  load plugins, write files or change privileges is refused. Pushed routes are
  ignored, pushed DNS servers are used for that route only.
- **Multi-hop** (`via = "laptop"`): a tunnel's encrypted packets go through another
  tunnel – WireGuard in WireGuard, OpenVPN in WireGuard or the other way round. First
  hop down → second hop blocked, nothing goes direct. Inner MTU set automatically.
- **Network profiles** (`[[network]]`): default route per Wi-Fi name + router MAC,
  e.g. at home direct, everywhere else through the tunnel ("Add the current network").
- **Hotel/train Wi-Fi login**: `shunt captive` / tray item opens a throwaway browser
  that goes direct.
- **Installer**: OpenVPN support, optional privacy on foreign networks (own MAC per
  Wi-Fi, no host name in DHCP, IPv6 privacy addresses).
- **Update check** every 3 hours (can be switched off): notification, tray item and a
  banner with the update command and a copy button.
- **Restart buttons**: tray "Restart service" / "Restart service and app", UI button,
  `shunt restart`.
- `shunt which NAME`: which route each running process takes. The UI warns when an app
  you just routed is still running in its old route (browsers keep their route).
- `shunt import FILE` (with sudo for root-only files like `/etc/wireguard/*.conf`).

### Fixed
- Config editor could overwrite changes made meanwhile (file or other window): saves
  on an old version are refused now, the UI reloads.
- Import/delete/PANIC confirmations could silently do nothing in the desktop window
  (browser dialogs) – replaced by an in-page dialog.
- A DNS server not reachable through its tunnel broke name resolution silently: now
  shown in status, overview and tray (yellow) and as a notification; logged once.
- White text on white select fields with dark GTK themes (Pop!_OS).
- Blank white window in VMs (software rendering).
- Installer: hung on the release lookup (timeouts), could install an older release
  than the current code.
- Orphaned tunnel files no longer block a re-import; clearer permission errors.

### Install / update
```sh
curl -fsSLo install.sh https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/HEAD/install.sh && sudo bash install.sh
```
Afterwards: tray → "Restart service and app".
