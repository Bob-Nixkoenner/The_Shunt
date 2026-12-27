# The Shunt for Windows

Status 15.10.2026: service, window, installer and kill switch work (tested in a
Windows 11 VM; not yet on a real laptop with Wi-Fi). Branch `windows-service`.

## How it works

The Linux way (cgroups, nftables marks, kernel WireGuard) does not exist on Windows. The
Windows build uses the same userspace core as Android (`internal/splitstack`):

```
Apps ─► wintun adapter "Shunt" (routes 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1)
          └─► gVisor stack (splitstack)
                ├─ program of the connection = exe path (GetExtendedTcpTable/UdpTable → PID → path)
                ├─ tunnel:<name> → WireGuard (wireguard-go, own netstack per tunnel)
                ├─ direct        → socket pinned to the real interface (IP_UNICAST_IF)
                └─ block         → reset
```

- `shuntd-win.exe` (`cmd/shuntd-win`): Windows service. Config `C:\ProgramData\Shunt\shunt.toml`
  – the same file format as Linux (`internal/winsvc.Translate` turns it into the core's JSON
  and reports what Windows cannot do yet). API: the `/v1` API of shuntd over a Unix socket
  (`C:\ProgramData\Shunt\shuntd.sock`, Windows 10+), served by `internal/winsvc`.
- `shunt-desktop.exe` (`cmd/shunt-desktop`): tray icon, toast notifications, autostart
  (Run key), single instance, window = Microsoft Edge in app mode showing the web UI
  (`internal/ui`, unchanged apart from a `platform` flag that hides Linux-only parts).
  The "Programs" list (`internal/winapps`) shows running programs and their rules.
- Programs are matched by file name (`app = ["firefox"]` → `firefox.exe` anywhere) or by path
  (`exe:C:\Tools\x.exe`). Rules by address, port and domain work as on Linux.
- `link:wifi|ethernet|mobile` routes: direct while the machine is on that kind of network, blocked otherwise
  (flows are cut when the kind changes).
- Network changes (Wi-Fi ↔ cable, new Wi-Fi) are followed every 3 s; the Wi-Fi name picks the
  `[[network]]` profile.
- Start in a route (launchers, "Start an app"): `shunt-desktop.exe run --via ROUTE -- PROGRAM`
  starts the program suspended; the service (`POST /v1/run`) puts it into a named job object
  of that route, then it is resumed. Children inherit the job, so the whole browser stays in
  the route (the Linux cgroup). The owner lookup checks the job (`IsProcessInJob`) and hands the
  engine a pinned app ID (`splitstack.Pinned`). Job names are kept in `state\jobs.json` for a
  service restart. Not in the job: the browser's updater service, a browser started by a link
  from another program (Explorer starts it), Edge preloaded by "Startup boost".
- Launchers (`internal/winapps/launchers.go`): Start menu shortcuts in the user's folder
  "The Shunt Launchers" to `shunt-desktop.exe run …`, described in `%APPDATA%\Shunt\launchers.json`.
  Chromium-family launchers get a new data folder `%USERPROFILE%\ShuntProfiles\<name>`. Existing
  Chromium profiles are not linked as on Linux: on Windows the browser binds cookies and saved
  passwords to its user data directory (App-Bound Encryption), a second directory cannot read them
  and deletes them from the shared profile (tested with Brave, same `Local State` keys).
- DNS guard (always on): Windows Firewall blocks port 53 for the DNS client service (Dnscache)
  except towards the adapter's DNS address. Without it, "smart multi-homed name resolution"
  asked the router's DNS (on-link, past the routes) in parallel to The Shunt. With the kill
  switch it stays while the service is stopped; without it a stop lifts it. Also lifted by
  `shuntd-win killswitch-off` and uninstall. It also blocks LLMNR/mDNS of the DNS
  client and NetBIOS name queries of the kernel (UDP 5355/5353/137), which broadcast names to the
  local network. The direct route uses the network's
  DHCP DNS server unless `dns.direct` is set.
- Host name lookups are made by Windows' DNS client service (svchost.exe) for every program, so the
  TUN shows svchost as the asker. The service reads which program asked from the DNS client's events
  (ETW, provider Microsoft-Windows-DNS-Client, event 3006, written in the asking process) and sends the
  query over that program's route: a Tor app's names through Tor, an app on another tunnel through it,
  an app whose tunnel is down into that tunnel (no answer, SERVFAIL), a blocked app nowhere (REFUSED).
  A program set to `direct` sends its own traffic past the tunnel, but its names still go the default
  route (through the tunnel when that is one), so they are never asked in the clear because of the
  split; use a domain rule (or `dns.direct` with a rule for the name) when a name must be asked
  directly. If the events cannot be read (log: "DNS askers: ..."), every name goes the default route.
  Names Windows still has in its cache are answered from there, whoever asked first.
- Kill switch (`[daemon] kill_switch`, **on by default** since 0.7.1; `false` turns it off):
  Windows Firewall blocks all outgoing traffic except the service, the adapter's address
  (= apps whose packets entered the split), the local network (without its DNS, ports 53/853)
  and DHCP. It stays while the service is stopped, after a crash and across a reboot, so nothing
  leaks before the service runs; only `kill_switch = false` (Configure), uninstalling or
  `shuntd-win killswitch-off` as Administrator (emergency) lift it.
  Windows' connectivity check (NCSI) could still go out in the first seconds of a boot, before
  the filtering engine enforces the filters (lab 13.11., about 1 s after DHCP). So at shutdown,
  with the kill switch on, the service sets the policy `NoActiveProbe=1`
  (`HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator`) for the next
  boot and takes it back as soon as it runs again (it then restarts Windows' connectivity check once the tunnels
  are up, because that check keeps the policy until its process restarts; the earlier value is saved in the state
  directory; a policy you set yourself is left alone). Uninstalling and `killswitch-off` take it
  back too. A hard power-off without a shutdown sets no hold.

## Install

**Setup.exe** (from the releases, built with Inno Setup from `packaging/windows/the-shunt.iss`): double-click, accept the administrator prompt, click through; restart Windows once if the tunnels stay down. Update: run the newer one over it; uninstall via *Settings → Apps*. Tunnel files: WireGuard `.conf` or Tailscale/Headscale `.ts` (Configure → Tunnels).

`packaging/windows/build.sh` builds `dist/the-shunt-windows-amd64.zip` (wintun.dll pinned by
checksum); `install.ps1` / `uninstall.ps1` inside. Details in `packaging/windows/README.txt`.

### Smart App Control

The programs are **not code-signed** (`Get-AuthenticodeSignature`: `NotSigned`). With **Smart App Control**
(Windows 11) switched on, Windows refuses to start an unsigned program and offers no "run anyway", unlike
SmartScreen: *"Smart App Control hat eine App blockiert, die möglicherweise unsicher ist"* for
`C:\Program Files\The Shunt\shunt-desktop.exe` (lab 20.11.: Code Integrity event 3077 for explorer.exe loading
it; the service `shuntd-win.exe` kept running, only the window app started from the Start menu was blocked).
Windows 11 can turn Smart App Control on by itself after an evaluation period, so a window that opened yesterday
may be blocked today. Check the state in *Settings → Privacy & security → Windows Security → App & browser
control → Smart App Control*, or `(Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy).VerifiedAndReputablePolicyState`
(0 off, 1 on, 2 evaluation).

What helps today: switch Smart App Control off there (Windows does not let you switch it back on without
reinstalling Windows), or use the web UI and `shunt` command line instead of the window (the service is not
affected). A real fix needs a code-signing certificate for the release files.

## Tor and SOCKS

`driver = "tor"` (Configure: Add a tunnel, Tor) runs `tor\tor.exe` from the install folder as a child of the service; bridges `snowflake`, `obfs4`, `meek` use `tor\pt\lyrebird.exe`. tor.exe and the transports always go out direct (the service adds those app rules) and the kill switch lets them send. Apps on the Tor route: TCP only, names through Tor, `.onion` works, an own circuit per app (`isolate`). `socks = "127.0.0.1:1080"` on any tunnel opens a SOCKS5 proxy whose connections leave through that tunnel (TCP; no UDP ASSOCIATE yet).

`via` on a Tor tunnel (Tor behind WireGuard) does **not** work on Windows yet: tor.exe cannot be put behind another tunnel there, and going out direct would show the foreign network Tor instead of the tunnel. Such a Tor tunnel is not started and stays down (log, warnings and `shunt check`: "via not supported on Windows"); apps on its route are blocked. Remove `via` or use Linux, where tor runs in the cgroup of the `via` route.

## Disguised WireGuard start (experimental)

`disguise = true` per tunnel (Configure → Tunnels) sends filler packets before each WireGuard handshake; see the README. The filler leaves through the tunnel's own socket, which stays pinned to the physical interface. Checked with unit tests and cross builds only, not yet on a Windows machine.

## Inbound protection and clock check

`[inbound] enabled = true` blocks new connections from the network to this PC (Windows Filtering Platform, a sublayer above Windows Firewall, so allow rules of installers do not open anything; the decoy ports of the defense are let in to the service only, see DEFENSE.md). Per network profile: `inbound = "closed"` (default), `"lan"` (ports from `[inbound] allow`, e.g. `tcp/1716`, only from private addresses) or `"open"` (no filtering). Answers to your own connections, DHCP, router discovery and loopback always work; nothing comes in through the tunnel. The filters are not persistent across a reboot of the filtering service, and are removed when the service stops cleanly. `[daemon] clock_check = true` (off by default) asks a few web servers for the time through the default route every 10 minutes and warns when the clock is off by more than 90 seconds.

## Not yet

OpenVPN (the Android trick needs fd passing; Windows needs another way), groups, DNS filter levels per rule/tunnel/network (the default level works, lists are downloaded straight over the real network), app firewall, restricting
the API to certain users (today every local user may use it; config files stay admin-only),
code signing (SmartScreen warns, Smart App Control blocks, see [Install](#smart-app-control)), WireGuard `allow_lan`, `via` hops are untested on Windows.

## Testing

- Unit tests run on Linux (`go test ./internal/...`).
- VM: VirtualBox, Windows 11 (Home is enough), NAT with `--nat-localhostreachable1 on` so the
  guest reaches the host's loopback as 10.0.2.2. Test tunnels: `go run ./test/android/wgserver
  -listen 127.0.0.1 -host 10.0.2.2 -out DIR` (then import `DIR/home.conf`, `work.conf`).
- An interactive window cannot be started from SSH; use `schtasks /create … /ru USER /it` + `/run`.
