# The Shunt

**Per-app and per-destination split tunneling for WireGuard, OpenVPN, Tailscale/Headscale and Tor –
on Linux, Windows and Android** (OpenVPN: Linux and Android; Tailscale/Headscale: Linux and Windows). Decide which traffic takes which tunnel – by application,
IP range, port or domain – with a kill switch that holds even when the daemon crashes.
Open source (Apache-2.0), no telemetry, no accounts, bring your own servers – chained into
multi-hop if you like. Built-in **Tor and SOCKS exits**, a DNS filter, three levels (**Simple,
Pro, Max Security**) and an optional network **defense**. The apps speak **English and German**.

> 🇩🇪 *Split-Tunneling pro App, IP und Port für WireGuard, OpenVPN und Tailscale/Headscale
> (Linux, Windows, Android; je nach Plattform) – fail-closed, ohne Telemetrie. Mit Tor- und SOCKS-Ausgängen, DNS-Filter,
> drei Stufen (Einfach, Profi, Max. Sicherheit) und optionaler Netzwerk-Abwehr; Oberfläche auf Deutsch
> und Englisch. Design-Dokument (deutsch): [docs/DESIGN.md](docs/DESIGN.md).*

> ⚠️ **Status: early beta.** Linux is the most tested (CI, a real install on a systemd host,
> one security review); Windows and Android are younger. Read [SECURITY.md](SECURITY.md) –
> especially *Known limits* – and try it in a VM before you rely on it.
> **Ideas, wishes and bug reports are very welcome** – open an
> [issue](https://github.com/Bob-Nixkoenner/The_Shunt/issues).

### How this project was made (please read)

This is a **vibe-coded** project: the code was written by an AI – Claude, Anthropic's
models, working through Claude Code – while I (Bob) steer it, test it on my own machines and
decide what gets built. I am not a professional developer. I know that many experienced
developers are sceptical of that, and I understand why: AI-written code can look right and
still be wrong, and nobody has reviewed every line the way a seasoned maintainer would. So:

- Don't take my word for it – the code is open, read it, run the tests, break it.
- Security-relevant parts have tests, an automatic CI (vet, race detector, fuzzing,
  `govulncheck`, integration tests in network namespaces) and one internal security review. A first external report is worked through (see
  [SECURITY.md](SECURITY.md)); an independent audit is requested but **has not happened**. Treat it as beta software.
- That is also why everything is under permissive, standard licences (see
  [License](#license)): use it, fork it, fix it, and tell me what is wrong.

<p align="center"><img src="docs/screenshots/linux-overview-dark.png" alt="The Shunt on Linux: tunnels with health and traffic, leak test, rules, DNS" width="900"></p>

```console
$ shunt ui                                   # web interface (local only)
$ shunt run --via tunnel:vps -- firefox      # Firefox through the VPS, rest direct
$ shunt run --via direct -- steam            # escape a tunnel default route
$ shunt run --group torrent -- qbittorrent   # use rules from the config
$ shunt status
$ shunt desktop set firefox-esr tunnel:vps   # menu entry always starts through the VPS
$ shunt leaktest                             # public IP + DNS resolver per route
$ shunt panic on                             # drop everything, now
$ sudo shunt import /etc/wireguard/home.conf # add a tunnel (.conf or .ovpn)
$ shunt import nl.ovpn --via tunnel:home     # OpenVPN inside WireGuard (multi-hop)
$ shunt captive                              # hotel Wi-Fi login past the tunnels
```

## Screenshots

All screenshots show invented data (documentation address ranges, made-up names), produced
with the mock daemon in [`test/mockd`](test/mockd) (Linux, Windows) or two test tunnels in the
emulator (Android).

**Linux** (the desktop app and `shunt ui` show the same interface; Windows uses it too):

| Overview, light | Configure |
|---|---|
| <img src="docs/screenshots/linux-overview-light.png" alt="Overview in the light theme" width="440"> | <img src="docs/screenshots/linux-configure.png" alt="Configure: tunnels, networks, app firewall, rules" width="440"> |
| **DNS filter** | **Apps** |
| <img src="docs/screenshots/linux-dns-filter.png" alt="DNS filter: levels, lists, statistics, recently blocked" width="440"> | <img src="docs/screenshots/linux-apps.png" alt="Apps: menu entries and launchers with their route" width="440"> |

A timed **pass** (everything direct, with a countdown) and **panic** (everything blocked)
are always one click away and cannot be missed:

<img src="docs/screenshots/linux-pass.png" alt="Pass: everything goes direct for 5 minutes" width="760">
<img src="docs/screenshots/linux-panic.png" alt="Panic: all traffic blocked" width="760">

**Windows** (native window, same interface; light and dark follow Windows):

| Overview | Configure (with the Windows-only kill switch) |
|---|---|
| <img src="docs/screenshots/windows-overview-light.png" alt="The Shunt on Windows 11: overview in the light theme" width="440"> | <img src="docs/screenshots/windows-configure.png" alt="Configure on Windows with the Windows Firewall kill switch" width="440"> |
| **Overview, dark** | **DNS filter, dark** |
| <img src="docs/screenshots/windows-overview-dark.png" alt="Overview in the dark theme on Windows" width="440"> | <img src="docs/screenshots/windows-dns-filter.png" alt="DNS filter on Windows" width="440"> |

**Android:**

<p>
<img src="docs/screenshots/android-status.png" alt="Android: status, tunnels, traffic" width="200">
<img src="docs/screenshots/android-tunnels.png" alt="Android: tunnels, battery saving, DNS servers" width="200">
<img src="docs/screenshots/android-apps.png" alt="Android: route per app" width="200">
<img src="docs/screenshots/android-dns-filter.png" alt="Android: DNS filter lists" width="200">
</p>

## Install (Debian, Ubuntu, Pop!_OS, Kali, Arch, Fedora)

Run the steps one by one (not as one pasted block):

```sh
curl -fL --connect-timeout 10 --max-time 120 -o install.sh https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/HEAD/install.sh
```

```sh
sudo bash install.sh --dry-run   # checks the system, shows what would happen, changes nothing
sudo bash install.sh
```

Want to read it first (it runs as root)? `less install.sh`, quit with `q`.
If the download hangs (no progress bar): press Ctrl+C and add `-4` to the curl
line (broken IPv6, common in VMs), or check DNS with `getent hosts raw.githubusercontent.com`.

The installer checks the system, installs `nftables` + `wireguard-tools`, fetches a
verified release, imports your WireGuard config, writes
`/etc/shunt/shunt.toml`, does a dry run and starts the service.
`sudo bash install.sh --dry-run` only shows what it would do. Each release also carries `the-shunt_*.deb` packages and a CycloneDX SBOM (`*.cdx.json`), both listed in `SHA256SUMS`. It takes the newest release
(pre-releases included) whose `SHA256SUMS` carry the release signature (`ssh-keygen -Y
verify`, key in `install.sh`) and hands over to the installer of that release, so code
merged after a release is not installed until it is released. The signed list names its
release (`# tag …`, from v0.7.1-rc24 on) and also covers the systemd units, desktop entry
and polkit policy (`shunt_linux_extras.tar.gz`); nothing the installer puts in place as root
is downloaded unsigned. Without a signed release it
builds from source. Everything is logged to
`/var/log/shunt-install.log`.
Uninstall: `sudo bash install.sh --uninstall` (`--purge` also deletes `/etc/shunt`).

Testing a branch before its release (e.g. in a VM): build that branch from source,

```sh
sudo SHUNT_REF=features bash install.sh --from-source
```

On Arch and Fedora the installer uses pacman/dnf; it needs Go, which it installs
itself if missing. Use a fresh WireGuard key per machine (two devices with one key
disturb each other).

## Install on Windows 10/11 (beta)

1. Download `the-shunt-windows-amd64-setup.exe` from the
   [latest release](https://github.com/Bob-Nixkoenner/The_Shunt/releases) (the file
   `SHA256SUMS` next to it has the checksum).
2. Double-click it and accept the administrator prompt. Windows SmartScreen may warn
   ("unknown publisher": the installer is not code-signed yet) – *More info → Run anyway*.
   **Smart App Control** (Windows 11), if it is switched on, does not offer "Run anyway" for
   unsigned programs and blocks the installer and the window app; see
   [docs/WINDOWS.md](docs/WINDOWS.md#smart-app-control) for what helps.
3. Click through the wizard. It installs the service, adds a Start-menu entry and, if you
   tick it, a desktop icon. **Restart Windows once** if the tunnels stay down afterwards.
4. Start **The Shunt** from the Start menu: tray icon plus a window (needs Microsoft Edge,
   which Windows has built in).
5. *Configure → Tunnels*: drag in a WireGuard `.conf` or a Tailscale/Headscale `.ts` file,
   then pick a route per program under *Programs*.

Update: run the newer setup over the old one. Uninstall: *Settings → Apps*. Prefer a ZIP
and PowerShell? `the-shunt-windows-amd64.zip` has `install.ps1` (run as Administrator).
Details and limits: [docs/WINDOWS.md](docs/WINDOWS.md).

## Install on Android (beta)

Download `shunt-<version>-android.apk` from the
[latest release](https://github.com/Bob-Nixkoenner/The_Shunt/releases) and open it (Android
asks to allow installs from your browser or file manager; the release APK is signed with the fixed release key; see docs/ANDROID.md). Details: [docs/ANDROID.md](docs/ANDROID.md).

## What works

- Several WireGuard and **OpenVPN** tunnels at once, each in its own routing table
  (OpenVPN: `.ovpn` with username/password or certificates; scripts, plugins and
  other root-level options in the file are refused, pushed routes are ignored,
  pushed DNS servers are used for that route)
- **Tailscale / Headscale tunnels**: a `NAME.ts` file (`login_server`, `auth_key`, optional
  `exit_node`) – on Linux Shunt runs its own `tailscaled` in a private network namespace
  (needs `tailscaled`/`tailscale` installed, and once `sudo shuntd setup-tailscale`: the
  service is not allowed network namespaces by default), on Windows it uses Tailscale's userspace client
  inside the service. With an exit node everything routed into the tunnel leaves through it
  (IPv4 only); without one only the tailnet is reachable. Not on Android yet
- **Multi-hop**: `via = "tunnel:home"` sends a tunnel's encrypted packets through
  another tunnel – WireGuard in WireGuard, OpenVPN in WireGuard, or the other way
  round. The first hop sees only the second hop's server, the second hop's server
  only the first hop's exit. First hop down → second hop blocked, nothing goes
  direct. The inner MTU is lowered automatically (Tor behind a tunnel: Linux only; on Windows such a Tor tunnel stays down, see
  [docs/WINDOWS.md](docs/WINDOWS.md)).
- **Wi-Fi vs. cable**: routes `link:wifi`, `link:ethernet`, `link:mobile` send a program
  out over that connection only, with Wi-Fi and cable plugged in at the same time
  (e.g. a download over cable, the browser over Wi-Fi). Not connected → blocked, never
  the other connection. Works as a tunnel's `via` too (`via = "link:wifi"`: that tunnel
  only over Wi-Fi). DNS: the DNS server that connection got, or your `dns.direct`
- **Local network past the tunnel** per tunnel (`allow_lan = true`): printer, NAS and
  router stay reachable for tunnelled apps; only directly attached private networks
- **Disguise the WireGuard start** per tunnel (`disguise = true`, experimental, off by
  default): sends filler packets before each handshake, as AmneziaWG clients do towards normal
  WireGuard servers. Works with normal servers and needs nothing there. It does not help if the
  network blocks UDP or the port, or looks at every packet; **not tested against real filters**. The
  values are 6 random packets of 10 to 50 bytes after one STUN packet, or `Jc`, `Jmin`, `Jmax`
  and `I1` to `I5` of an AmneziaWG file. Files that need an AmneziaWG server (`S1`-`S4`, changed
  `H1`-`H4`, header protection, random trailers) are refused. On Linux such a tunnel runs in
  wireguard-go instead of the kernel and can be slower
- **Hint when a network may block WireGuard**: a tunnel that tries for a minute without an
  answer while the direct DNS server answers says so, with what can help (port 443/udp at
  the server, OpenVPN over TCP, Tor). A server that is off looks the same from here
- **Panic hotkey**: bind `shunt panic on` to a key in your desktop's keyboard settings
  (COSMIC/GNOME: Settings → Keyboard → Custom Shortcuts)
- **App firewall**: programs without a rule are held when they first go online and you
  choose the route in a dialog (remembered); no answer → default route after 30 s, or
  blocked until you decide (paranoid). Only desktop-session programs, never system services
- **Network profiles**: `[[network]]` per Wi-Fi name and router MAC – e.g. at home
  everything direct, everywhere else through the tunnel, and the direct DNS per network
  (`dns_direct = "pihole"` at home, `"system"` = whatever the network hands out)
- **Hotel/train Wi-Fi**: login pages are detected after every network change; the app
  asks whether to open it in a throwaway browser that goes direct (also `shunt captive`
  or the tray). The check is a plain-HTTP request to nmcheck.gnome.org past the tunnels: on
  by default, off with `daemon.config_check = "strict"` (Max Security level); an explicit
  `daemon.captive_check = true|false` always wins. Without it, open the login browser yourself
- Disguise in foreign networks (Linux, NetworkManager), **on by default**: a new MAC address
  on every connection (Wi-Fi and cable), no host name in DHCP, device IDs (DHCPv6 DUID,
  client ID) and IPv6 addresses not derived from the device. Trusted networks say otherwise
  per `[[network]]` (`mac = "permanent"`, `dhcp_hostname = "send"`); `mac = ""` /
  `dhcp_hostname = ""` in `[daemon]` switch it off. At home use "the real one" in the profile
  if your router has a reservation or MAC filter.
- **Quiet mode** (Linux, **on by default**): on networks you have not trusted, nothing that
  announces the computer leaves Wi-Fi/cable: multicast, broadcast, KDE Connect, Syncthing,
  mDNS, LLMNR, NetBIOS, SSDP (DHCP, DHCPv6 and IPv6 neighbour discovery keep working).
  A profile with incoming = LAN, the real MAC or the host name sent counts as trusted and is
  not quiet, so local names and devices work at home. `daemon.quiet = false` or per
  `[[network]]` `quiet = true|false`. On Windows the same set is dropped by persistent WFP
  filters (also in the minutes between boot and the start of the service; a system shutdown
  puts them back, a trusted network or `quiet = false` lifts them, `shuntd-win killswitch-off`
  removes them). Local names (LLMNR/NetBIOS/mDNS) do not resolve on untrusted networks then.
- **Windows disguise** (like Linux: `daemon.mac`, `daemon.dhcp_hostname`, per `[[network]]`; measured in the
  lab, see `docs`): the DHCP FQDN options (v4 option 81, DHCPv6 FQDN) are dropped at once on foreign
  networks (per adapter `RegistrationEnabled = 0`). Cable adapters on the PCI/USB bus get a locally
  administered MAC: `random` = new at every start of the computer (chosen at shutdown, so no
  reconnect at boot), `stable` = one fixed address per adapter derived from a machine secret;
  `permanent`/`""` or a trusted profile puts the real one back (adapter restart). Wi-Fi uses Windows'
  own random addresses (`netsh wlan`, the driver must support them). **Limits Windows sets:** the
  DHCP client reads the computer name (option 12) and its DHCPv6 DUID (which carries the real MAC)
  only when it starts and cannot be restarted. So at shutdown Shunt writes a neutral name
  (`DESKTOP-XXXXXXX`) and DUID, the next boot's client sends those, and Shunt puts the real values
  back once it runs. The very first start after installing, a power cut or crash, and a trusted
  network until the next restart (it sees the neutral name) are not covered. The real computer name
  (NetBIOS, domain) is never changed. Every changed value is saved in `state\tarnung.json` and put
  back on stop, after a crash and on uninstall. A MAC filter at home needs a profile with `mac =
  "permanent"`; adapters on the ROOT bus (VPN, Hyper-V switches) are left alone.
- Rules by **process group**, **CIDR**, **port** and **domain**, first match wins
- **DNS per route**: each route has its own upstream (Pi-hole, Unbound, AdGuard Home,
  plain/DoT/DoH). Whatever goes through a tunnel is resolved through that tunnel;
  every port-53 query on the machine is caught, DoT is blocked, known DoH hosts
  get NXDOMAIN, EDNS client subnet is stripped
- `shunt run` starts a program inside a route; children inherit it
- **App rules** (`app = ["firefox-esr", "flatpak:org.qbittorrent.qBittorrent"]`): programs
  are moved into their route the moment they start, no wrapper needed (best effort: a
  socket opened in the first milliseconds keeps its old route – use `shunt desktop` or
  `shunt run` where that matters)
- **Menu entries** through a route (`shunt desktop`), race free, per user, reversible
- **Desktop app** (*The Shunt* in the application menu): tray icon that is green when
  you are protected, yellow when a tunnel has no connection (its apps are blocked),
  red on panic or when the service is gone, yellow too when a route's DNS server
  does not answer; desktop notifications on every change; restart buttons;
  PANIC in the tray menu; the UI in its own window; start at login
- **Web UI** (`shunt ui`): tunnel health, apps per route, app launcher, menu entries,
  leak test, panic button – local only, token-protected, no external resources
- **Leak test**: public IP and DNS resolver of every route, with verdicts
- **Security check** (`shunt check`, banners and notes in the UI): weak OpenVPN files, DNS
  that can go past the tunnels, a disabled kill switch … (exit status 1 when something is
  bad). `daemon.config_check = "strict"` (set by the Max Security level) raises every finding one
  level and makes OpenVPN without tls-crypt, allowed DoH/DoT and everything-else-direct "bad"
  and direct rules warnings. Notes about your own settings (an app that goes direct on
  purpose, a provider's OpenVPN file) can be hidden for a day, a week or for good (UI, tray,
  Android, `shunt warnings`); "bad" findings, a tunnel down or a leak never can. Hidden ones
  stay listed ("n warnings hidden") and the list never leaves the device
- **Configure in the UI**: rules (apps, profiles, domains, IPs, ports), DNS servers, default
  route, WireGuard import by drag & drop – every change is checked like `shuntd check`
  before it is written, the old file is kept as `shunt.toml.bak`, and a config that cannot
  be applied is rolled back automatically. A raw TOML editor (keeps comments) is there too.
- **Launchers per profile**: `shunt desktop clone firefox-esr tunnel:vps --name "Firefox SM"
  --args "--new-instance -P sm"`, or one click per Firefox profile in the UI; app rules can
  also match the command line (`args = ["-P sm"]`)
- **Kill switch built into the routing table**: tunnel down, interface deleted or
  daemon stopped → tunnelled traffic gets *unreachable*, never the physical NIC
- **IPv6 strict**: tunnels without IPv6 block IPv6 instead of leaking it
- Panic mode, optional boot lockdown, DDNS endpoint re-resolution
- Kernel WireGuard, with in-process wireguard-go as fallback
- wg-quick files are imported; `PostUp` & co. are **ignored** (no root shell
  hooks from config files you got from somewhere)
- **Tor and SOCKS** (Linux; details for Windows and Android below): a tunnel with
  `driver = "tor"` runs a Tor client (built in or system tor) with optional bridges (obfs4, snowflake,
  meek, webtunnel), one circuit per rule, `.onion` names; `shunt tor-all` sends everything through Tor
  and the kill switch then lets only Tor's own relay connections out. `socks = "127.0.0.1:1080"` on any
  tunnel opens a local SOCKS5 proxy that leaves through that tunnel. Tor's connections to its relays use
  the normal network (see [SECURITY.md](SECURITY.md)); on Linux a Tor tunnel can sit behind another
  tunnel with `via`. Tor does not make The Shunt an anonymity tool by itself
- **Levels:** *Simple* (default), *Pro* and *Max Security* in the window and the Android app. Pro
  shows more settings; Max Security turns on strict config checks and the defense below
- **Defense** (Linux, off by default, on in Max Security): decoy ports, sensors for scans, ARP/DHCP/DNS
  tricks and brute force, alert level, network classes (unclear / unsafe / safe), optional blocking
  and an evidence log, all local. Android has a lighter watcher (no decoys, no blocking, code only,
  not yet run on a device when this was written); Windows has no defense yet. Details and limits:
  [docs/DEFENSE.md](docs/DEFENSE.md)
- **Languages:** the window, tray, Android app and the Windows setup are in English and German
  (follows the system); the command line and `install.sh` are still English
- Unprivileged CLI talking JSON over a Unix socket; GUIs can plug in the same way

## Windows (beta)

Windows 10/11: a service plus a tray app and window, with the same `shunt.toml`, web UI,
per-program routes (by file name or path), rules by address/port/domain, WireGuard,
Tailscale/Headscale, **Tor and SOCKS exits** (a Tor tunnel behind another tunnel with `via` does not work yet),
disguise in foreign networks (MAC, host name), the three levels, panic, pass, leak test and a kill switch
(Windows Filtering Platform).
Install: see [Install on Windows](#install-on-windows-1011-beta). Screenshots: [above](#screenshots). DNS filter: default level only. Not yet: OpenVPN, groups, app
firewall. Details in [docs/WINDOWS.md](docs/WINDOWS.md).

## Android

An app with the same split-tunnel core: WireGuard and OpenVPN tunnels at once, multi-hop,
a route per app, a DNS filter with the same lists as the desktop, panic and a timed pass.
No account, no telemetry.

- **Kill switch**: with Android's "Always-on VPN" and "Block connections without VPN" the
  app tells you when it is missing; the status bar icon shows how many tunnels work.
  Switch both on: without the block, Android itself lets a little past the VPN (DNS for a
  moment while the VPN starts, apps whose connection was opened before it).
- **What the block does not cover**: while no VPN is there (measured after a force-stop of the app),
  Android keeps TCP and Java name lookups closed, but lookups by native code
  (`getaddrinfo` without `AI_ADDRCONFIG`, for example `ping`) go out in plain text, all of them,
  for as long as the VPN is away (Android 15 emulator). This is Android's behaviour and hits other
  VPN apps too (measured with WG Tunnel). Android's *Private DNS* set to a provider kept the names
  out of plain text, but lookups then go past The Shunt's DNS filter; how the two get along is not tested.
- **Crash and restart**: a second small process keeps the VPN interface up when the app's process
  dies, so everything stays blocked until the VPN runs again. In the lab (Android 15 emulator,
  32 kills, 10 of them with Android's block, and 5 crashes in native code) it ran again after 0.4
  to 1.5 seconds (once 4.7), and no lookup or connection got past it; none either in 25 restarts of the
  VPN. If both processes die at once, the phone is without a VPN until Android starts one of them
  again: 2 to 17 seconds in the lab, at worst about a minute.
- **Tunnels on demand** (default): a WireGuard tunnel no app uses is closed after a few
  minutes and made again on the first connection, so it costs no battery while idle.
- **DNS servers**: a query without an answer is asked of the next server; your own servers
  can be added, and the DNS lines of the tunnels can be ignored.
- **Apps with their own DNS server** (a built-in 8.8.8.8): allowed by default; per app or for all
  apps they can be redirected to The Shunt's DNS and filter, or the queries of an app are refused. DNS
  hidden in ordinary HTTPS is only caught for known providers.
- **Devices at home** (Ports tab, from Pro on): address ranges, optionally with ports and apps, always go
  through the tunnel you choose; blocked apps stay blocked. A WireGuard tunnel can pause at home: where
  its own server answers over the Wi-Fi (no location permission needed); all other tunnels stay on.
- **Tor** built in (GitHub APK and Play build; the F-Droid build uses Orbot), with bridges.
- **Levels** Simple, Pro and Max Security; from Pro on, *Known Wi-Fi networks* (Apps tab) give a
  Wi-Fi its own route and DNS filter; only a hash of the name is stored, reading the name needs the
  optional location permission.
- **Tunnel keys** are sealed with a key in the Android Keystore.
- English and German; light and dark theme follow the system.

Beta. The APK is in the [releases](https://github.com/Bob-Nixkoenner/The_Shunt/releases)
(signed with the fixed release key when the CI signing secret is set, otherwise with a debug key and then without in-place updates).
Details:
[docs/ANDROID.md](docs/ANDROID.md).

<img src="docs/screenshots/android-status-light.png" alt="Android: status in the light theme" width="220">

## Roadmap – what it should be able to do one day

Nothing here is promised; it is the list I would like to get to, in no strict order.
Tell me what matters to you.

- Windows: OpenVPN, DNS filter per rule/tunnel/network, app firewall, groups, code signing; test on real hardware
- Android: Tailscale/Headscale
- Provider wizard (Mullvad automatic, Proton guided) instead of hand-made config files
- A start button and route check for launchers everywhere, default browser through a launcher
- SBOM, reproducible builds, an independent security review
- macOS (only if someone wants to help), Rosenpass / AmneziaWG, an eBPF backend
- Per-app LAN blocking, more block lists, a panic hotkey that works out of the box

## Multi-hop and OpenVPN example

```toml
[tunnel.home]                    # WireGuard to your own server
config = "tunnels/home.conf"

[tunnel.nl]                      # OpenVPN provider, reached through "home"
config = "tunnels/nl.ovpn"
driver = "openvpn"
auth   = "tunnels/nl.auth"       # username and password, two lines, mode 600
via    = "tunnel:home"

[[rule]]
app   = ["firefox"]
route = "tunnel:nl"              # Firefox: home -> nl -> internet
```

`shunt run --via tunnel:home -- thunderbird` still uses `home` alone at the same time.
Swap the order by moving `via` to the other tunnel.

## Wi-Fi and cable at the same time

```toml
[[rule]]
app   = ["qbittorrent"]
route = "link:ethernet"          # downloads over the cable only

[[rule]]
app   = ["firefox"]
route = "link:wifi"              # Firefox over the Wi-Fi only

[tunnel.sd1]
config = "tunnels/sd1.conf"
via    = "link:wifi"             # this tunnel's packets leave over the Wi-Fi
```

Or ad hoc: `shunt run --via link:wifi -- firefox`. Which interface is which kind is
found out automatically (sysfs: Wi-Fi, physical Ethernet incl. USB, WWAN modems);
with two of a kind the one with the lower route metric wins. `shunt status` warns
when a link route is used but not connected.

## How it works

```
shunt run ──► shuntd moves the process into a cgroup (apps/via/tunnel-vps)
                         │
nftables (route hook):  socket cgroupv2 … → meta mark 0x530002  → kernel re-routes
                         │
ip rule fwmark 0x530002 → table 5302:  default dev sh-vps
                                       unreachable default metric 4096  ← kill switch
```

Details, threat model and roadmap: [docs/DESIGN.md](docs/DESIGN.md).

## DNS example

```toml
[dns]
direct = "pihole"                       # direct traffic asks the local Pi-hole

[dns.upstream.pihole]
addr = "192.168.1.2"

[dns.upstream.adguard]                  # AdGuard Home at the end of the tunnel
addr = "https://10.208.0.1/dns-query"
tls_name = "adguard.example.org"

[tunnel.vps]
config = "/etc/shunt/tunnels/vps.conf"
dns = "adguard"                         # default would be DNS= from vps.conf

[[rule]]
name   = "Streaming direct"
domain = ["netflix.com", "nflxvideo.net"]   # covers subdomains
route  = "direct"
```

Fallback: `fallback = "google"` under `[dns]` (with a `[dns.upstream.google]` of `8.8.8.8`) is asked, over the same route, when a route's own server does not answer. It is only added to routes whose servers are public addresses; a private resolver such as the Pi-hole above is never replaced by a public one. A plain UDP query that gets no answer is sent once more after 1.5 s before the fallback is tried.

Domain rules work on the addresses a name resolves to, so other sites on the same CDN
address follow the same route. Apps with their own hard-coded DNS-over-HTTPS bypass
domain rules (app, IP and port rules still apply).

On Pop!_OS/Ubuntu glibc asks systemd-resolved via varlink instead of port 53; the
installer offers `shuntd fix-nsswitch` (reverted on uninstall).

## Apps that wait for connections (port list)

On Android, other devices in a tunnel can only reach apps on the phone through ports you open (tab **Ports**,
Pro level). The list of known apps and their ports is [`portlist/portlist.json`](portlist/portlist.json).
**Missing an app?** Open a pull request that adds one entry: `name`, `ports` (`tcp/PORT`, `udp/PORT` or
`tcp/FIRST-LAST`, at most 64 ports per range), and a one-line `note`. Only ports the app really listens on, and nothing
personal (no addresses, names or keys). The app can refresh the list from GitHub (button in the Ports tab).

## DNS filter (blocklists)

Blocked names get NXDOMAIN inside Shunt – the query never leaves the machine. Three levels
that build on each other (normal = low + its own lists, paranoid = normal + its own); which one applies depends on where a query comes from.
**The default lists: [docs/DNS-LISTS.md](docs/DNS-LISTS.md)** (generated from [`dnslists/defaults.toml`](dnslists/defaults.toml) –
missing something? Open an issue or a PR for that file; forks only change that file).
Pick the default level at install time with `sudo bash install.sh --dns-level=1|2|3`.

```toml
[dns_filter]
default  = "normal"                     # everything without its own level
# Optional - without these three the built-in lists apply (docs/DNS-LISTS.md); setting them replaces the built-in lists of that level:
low      = ["hagezi:light", "hagezi:tif.mini", "malware"]   # "hagezi:<file>", RPiList file names or https:// URLs
normal   = ["hagezi:pro", "spam.mails"]       # + everything of low
paranoid = ["hagezi:pro.plus", "crypto", "gambling"]   # + everything of normal
allow    = ["example.com"]              # never blocked (with subdomains)
allow_lists = ["https://example.org/whitelist.txt"]  # lists of names that are never blocked

[tunnel.vps]
config = "/etc/shunt/tunnels/vps.conf"
dns_filter = "normal"                   # your own AdGuard filters behind it anyway

[[network]]
name = "work"
ssid = ["Corp-WLAN"]
default_route = "direct"
dns_filter = "paranoid"                 # direct and Wi-Fi/cable routes on this network

[[rule]]
name = "Brave strict"
app = ["brave"]
dns_filter = "paranoid"                 # no route: only the filter level changes
```

Order: rule (app/group) → tunnel → network → default. Only lists of levels that are used
somewhere are downloaded (daily refresh, through the default route). Names routed with a
domain rule and the Wi-Fi login browser are never filtered.

Lists can be pasted as a whole block in the UI (one URL per line, like a Pi-hole adlist
export or the copy block of a list page). Understood formats: hosts files, plain domain
lists and AdGuard syntax (`||name^`), so **AdGuard Home lists work too**. `allow_lists`
works the other way round: a name on such a list is never blocked (`@@||name^` is read too).
Size limits: a downloaded list may have up to 128 MiB (a bigger one is refused, the last good copy
stays), a local file (`file:`) up to 256 MiB; a bigger local file is read up to the last full line
below that, with a warning in the log and "truncated" next to the list. A list keeps at most 20 million
names (the same warning beyond that). In memory a list takes about 8 bytes per name.

### Where the lists come from, and what is on by default

The lists are downloaded when they are used (they are not part of The Shunt) from two
projects – many thanks to both for building and maintaining them:

- **[HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists)** (GPL-3.0), written
  `hagezi:<file>`, e.g. `hagezi:pro`. Shunt uses the adblock format, where `||name^` also
  covers the subdomains. Multi **LIGHT, NORMAL, PRO, PRO++ and ULTIMATE build on each other**
  (each contains the one before), so a bigger one makes the smaller ones unnecessary; the
  defaults still use a bigger one per higher level, which keeps `low` small and costs only a
  little overlap. The *threat intelligence* lists (`hagezi:tif.mini`,
  `tif.medium`; the full `tif` has about 2 million names and is too big for most machines),
  `hagezi:fake` and `hagezi:popupads` come on top.
- **[RPiList/specials](https://github.com/RPiList/specials/tree/master/Blocklisten)**: German
  phishing, scam, spam and family lists, written as plain file names (`malware`, `crypto`, …).

| Level | In the defaults | What to expect |
|---|---|---|
| `low` | HaGeZi **LIGHT** (basic ads, trackers, telemetry; minimal breakage), HaGeZi **TIF mini** (malware, phishing, C2), RPiList phishing, malware and a few more | The safe minimum. Hardly ever breaks a site |
| `normal` (default) | + HaGeZi **PRO** (the maintainer's own recommendation), RPiList spam, crypto scams, dubious shops, fake science (+ the Windows telemetry lists on Windows) | Good ad and tracker blocking; rare breakage |
| `paranoid` | + HaGeZi **PRO++**, RPiList gambling, dating, proxies, youth protection, domain squatting, adult content | Aggressive. Expect to allow a name now and then (`allow`) |

The default `normal` downloads about 46 MB of lists (memory: roughly three times that; the big
RPiList `malware` list is a third of it). HaGeZi **ULTIMATE** (most aggressive) and the full
**TIF** are not in any default; add them yourself if you want them
(`paranoid = ["hagezi:ultimate"]`, `hagezi:tif.medium`).

## Manual build

```sh
sudo apt install nftables wireguard-tools   # wireguard-tools only for `wg genkey`
go build -o bin/ ./cmd/shuntd ./cmd/shunt   # Go toolchain is fetched automatically

sudo install -m755 bin/shuntd bin/shunt /usr/local/bin/
sudo install -d -m700 /etc/shunt/tunnels
sudo install -m600 my-vps.conf /etc/shunt/tunnels/vps.conf
sudo install -m644 packaging/shunt.toml.example /etc/shunt/shunt.toml
sudo groupadd --system shunt && sudo usermod -aG shunt "$USER"   # restart afterwards (logging out is not always enough)

sudo shuntd -c /etc/shunt/shunt.toml check  # dry run: validates and prints the nft ruleset

sudo install -m644 packaging/systemd/shuntd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now shuntd
```

Uninstall / emergency exit: `sudo systemctl disable --now shuntd && sudo shuntd cleanup`
(stopping the daemon alone keeps the kill switch for tunnels active – on purpose; direct
traffic, DNS included, goes on).

## Testing

```sh
go test ./...                               # unit tests, golden nft ruleset
sudo ./test/integration/run.sh              # end-to-end in network namespaces
sudo SHUNT_DRIVER=userspace ./test/integration/run.sh
```

The integration test builds a small internet in two network namespaces (WireGuard
server + "whoami" HTTP server) and checks every route, the kill switch, panic mode
and fail-closed behaviour after the daemon stops.

`go run ./test/mockd -s /tmp/mock.sock` is a fake daemon with invented data: run
`shunt -s /tmp/mock.sock ui` against it to try the web interface or to take screenshots
without real tunnels, addresses or keys.

`test/farm.sh` runs all CI checks (gofmt, vet, unit tests, race detector, fuzzing,
cross builds, govulncheck, both integration drivers; `--full`: installer in Arch,
Fedora and Debian containers) spread over machines reachable by SSH, listed in
`~/.config/shunt-farm/hosts`. `test/farm.sh --help` explains the host flags.

## Security

Short version of [SECURITY.md](SECURITY.md):
- fail-closed everywhere (tunnel down, daemon stopped or crashed, boot)
- the daemon runs with a short list of capabilities (network admin, eBPF and
  perf monitoring, raw and low-port sockets, chown; see `packaging/systemd/shuntd.service`) in a
  tight systemd sandbox; the CLI and UI never run as root
- changes need root or polkit (admin password); status, starting apps and
  PANIC never wait for a password
- Tor connects to its relays over the normal network; known limits and the fixed findings of the
  external report are listed in [SECURITY.md](SECURITY.md)
- **per-app routing is not a sandbox** against a program that actively tries
  to get out – for that, route everything through the tunnel

## License

**Apache-2.0** for The Shunt itself (see [LICENSE](LICENSE)) – free to use, change and
share, also commercially; no warranty (and with AI-written code, please take that line
seriously).

It builds on other open-source software under compatible licences, among them
[wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT), [gVisor](https://gvisor.dev)
(Apache-2.0), [Tailscale](https://github.com/tailscale/tailscale) (BSD-3-Clause),
[miekg/dns](https://github.com/miekg/dns) (BSD-3-Clause), Wintun (the Windows ZIP/installer
ships WireGuard's signed `wintun.dll` under its own redistribution terms) and, for
OpenVPN tunnels, OpenVPN 2 (GPL-2.0, a separate program that is only started,
not linked). `go.mod` lists the Go libraries.
