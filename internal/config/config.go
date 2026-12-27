// Package config loads and validates the shuntd configuration (TOML).
package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Bob-Nixkoenner/the_shunt/internal/defense"
	"github.com/Bob-Nixkoenner/the_shunt/internal/netdetect"
)

// DefaultPath is where shuntd looks for its config.
const DefaultPath = "/etc/shunt/shunt.toml"

// Config is the top level config file.
type Config struct {
	Daemon  Daemon            `toml:"daemon" json:"daemon"`
	DNS     DNS               `toml:"dns" json:"dns"`
	Tunnels map[string]Tunnel `toml:"tunnel,omitempty" json:"tunnel,omitempty"`
	Groups  map[string]Group  `toml:"group,omitempty" json:"group,omitempty"`
	Rules   []Rule            `toml:"rule,omitempty" json:"rule,omitempty"`
	// Networks change the default route depending on where you are.
	Networks []Network `toml:"network,omitempty" json:"network,omitempty"`
	// Firewall: what happens to programs without a rule.
	Firewall *Firewall `toml:"firewall,omitempty" json:"firewall,omitempty"`
	// DNSFilter: blocklists (nil = defaults, see DefaultDNSFilter).
	DNSFilter *DNSFilter `toml:"dns_filter,omitempty" json:"dns_filter,omitempty"`
	// Inbound: protection against incoming connections (nil = off).
	Inbound *Inbound `toml:"inbound,omitempty" json:"inbound,omitempty"`
	// Gateway: route the traffic of other devices/VMs behind this machine
	// (nil = off).
	Gateway *Gateway `toml:"gateway,omitempty" json:"gateway,omitempty"`
	// Defense: decoys, attack detection and blocking (nil = off). Events
	// stay on this machine.
	Defense *defense.Config `toml:"defense,omitempty" json:"defense,omitempty"`
}

// Firewall modes for programs without a rule.
const (
	FirewallOff   = "off"   // they take the default route (as before)
	FirewallAsk   = "ask"   // held until you choose a route; after Timeout the default route
	FirewallBlock = "block" // held until you choose; no timeout
)

// Firewall configures the app firewall. Only programs of the desktop
// session are held; system services never are.
type Firewall struct {
	Mode string `toml:"mode" json:"mode"`
	// Timeout (ask mode): seconds until an unanswered program gets the
	// default route. Default 30.
	Timeout int `toml:"timeout,omitempty" json:"timeout,omitempty"`
	// AskTerminal: also hold programs started from a terminal. Default:
	// they take the terminal's route without asking.
	AskTerminal bool `toml:"ask_terminal,omitempty" json:"ask_terminal,omitempty"`
}

// FirewallMode returns the mode in effect on network (a [[network]] name,
// "" = none matched).
func (c *Config) FirewallMode(network string) string {
	for _, n := range c.Networks {
		if n.Name == network && network != "" && n.Firewall != "" {
			return n.Firewall
		}
	}
	if c.Firewall == nil || c.Firewall.Mode == "" {
		return FirewallOff
	}
	return c.Firewall.Mode
}

// FirewallTimeout returns the ask timeout.
func (c *Config) FirewallTimeout() int {
	if c.Firewall == nil || c.Firewall.Timeout <= 0 {
		return 30
	}
	return c.Firewall.Timeout
}

// Network is a known network (home, office). While connected to it, its
// default_route replaces daemon.default_route; everywhere else the daemon's
// default applies. All given criteria must match; within one, any entry.
type Network struct {
	Name string `toml:"name" json:"name"`
	// SSID: Wi-Fi names. Easy to fake: combine with gateway_mac when the
	// profile relaxes protection (e.g. default_route = "direct").
	SSID []string `toml:"ssid,omitempty" json:"ssid,omitempty"`
	// GatewayMAC: MAC address of the default gateway (router).
	GatewayMAC   []string `toml:"gateway_mac,omitempty" json:"gateway_mac,omitempty"`
	DefaultRoute string   `toml:"default_route" json:"default_route"`
	// Firewall overrides firewall.mode on this network ("" = keep).
	Firewall string `toml:"firewall,omitempty" json:"firewall,omitempty"`
	// DNSDirect overrides dns.direct on this network: an upstream name, or
	// DNSSystem for the resolvers the network hands out ("" = keep). Link
	// routes follow it too.
	DNSDirect string `toml:"dns_direct,omitempty" json:"dns_direct,omitempty"`
	// DNSFilter: filter level for traffic leaving directly into this
	// network (direct and link routes; "" = dns_filter.default).
	DNSFilter string `toml:"dns_filter,omitempty" json:"dns_filter,omitempty"`
	// DHCPHostname overrides daemon.dhcp_hostname on this network ("" =
	// keep). Without gateway_mac a Wi-Fi profile gets it before it
	// connects; otherwise it applies once the network is recognised (the
	// address is then renewed).
	DHCPHostname string `toml:"dhcp_hostname,omitempty" json:"dhcp_hostname,omitempty"`
	// MAC overrides daemon.mac on this network ("" = keep); recognised
	// like dhcp_hostname. A new MAC takes effect from the next connection.
	MAC string `toml:"mac,omitempty" json:"mac,omitempty"`
	// Quiet overrides daemon.quiet on this network (nil = keep; a network
	// that counts as trusted is not quiet unless this says true).
	Quiet *bool `toml:"quiet,omitempty" json:"quiet,omitempty"`
	// Inbound: closed | lan | open while on this network ("" = closed),
	// InboundAllow the ports "lan" lets in (nil = inbound.allow).
	Inbound      string   `toml:"inbound,omitempty" json:"inbound,omitempty"`
	InboundAllow []string `toml:"inbound_allow,omitempty" json:"inbound_allow,omitempty"`
	// Class tells the defense how far this network is trusted: unknown |
	// unsafe | safe ("" = unknown). The old values still work: public =
	// unknown, trusted and managed = safe.
	Class string `toml:"class,omitempty" json:"class,omitempty"`
}

// NetClass returns the defense class of the network described by info: the
// class of the matching [[network]] profile, unknown for an unrated network.
func (c *Config) NetClass(info netdetect.Info) defense.Class {
	if n := c.MatchNetwork(info.SSID, info.GatewayMAC); n != nil {
		return defense.Class(n.Class).Normalize()
	}
	return defense.ClassUnknown
}

// DNSSystem as a network's dns_direct: the network's own resolvers (DHCP).
const DNSSystem = "system"

// MatchNetwork returns the first network matching the current SSID and
// gateway MAC, or nil.
func (c *Config) MatchNetwork(ssid, gatewayMAC string) *Network {
	gatewayMAC = strings.ToLower(gatewayMAC)
	for i, n := range c.Networks {
		if len(n.SSID) > 0 && (ssid == "" || !contains(n.SSID, ssid)) {
			continue
		}
		if len(n.GatewayMAC) > 0 {
			ok := false
			for _, m := range n.GatewayMAC {
				ok = ok || (gatewayMAC != "" && strings.EqualFold(m, gatewayMAC))
			}
			if !ok {
				continue
			}
		}
		return &c.Networks[i]
	}
	return nil
}

// DHCP host name modes (daemon.dhcp_hostname, network dhcp_hostname).
const (
	HostnameNone = "none"
	HostnameSend = "send"
)

func validHostname(m string) bool {
	return m == "" || m == HostnameNone || m == HostnameSend
}

// MAC address modes (daemon.mac, network mac).
const (
	MACRandom    = "random"    // new on every connection
	MACStable    = "stable"    // own per network, the same each time
	MACPermanent = "permanent" // the device's real one
)

func validMAC(m string) bool {
	return m == "" || m == MACRandom || m == MACStable || m == MACPermanent
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Daemon holds daemon wide settings.
type Daemon struct {
	Socket      string `toml:"socket,omitempty" json:"socket,omitempty"`
	SocketGroup string `toml:"socket_group,omitempty" json:"socket_group,omitempty"`
	// CgroupRoot is the cgroup (relative to the cgroup2 mount) shuntd owns.
	// Empty means: the cgroup shuntd was started in (systemd Delegate=yes).
	CgroupRoot   string `toml:"cgroup_root,omitempty" json:"cgroup_root,omitempty"`
	DefaultRoute string `toml:"default_route,omitempty" json:"default_route,omitempty"`
	// APIAuth: "polkit" (default) – config changes, reload and lifting panic
	// need root or polkit authorization; "group" – every socket_group
	// member may do everything.
	APIAuth string `toml:"api_auth,omitempty" json:"api_auth,omitempty"`
	// DHCPHostname (Linux, NetworkManager): whether your Wi-Fi and cable
	// profiles send the host name in DHCP: none | send. Default (key
	// missing): none. An explicit "" leaves the profiles alone. A
	// [[network]] can say otherwise (e.g. send at home). No omitempty: an
	// explicit "" must survive saving, or the default would take over.
	DHCPHostname string `toml:"dhcp_hostname" json:"dhcp_hostname"`
	// MAC (Linux, NetworkManager): the MAC address Wi-Fi and cable profiles
	// show a network: random | stable | permanent; "" leaves the profiles
	// alone (default when the key is missing: random). random and stable also keep the device's own IDs out of DHCP
	// (DHCPv6 DUID and DHCPv4 client ID follow the MAC) and out of IPv6
	// addresses (stable-privacy). A [[network]] can say otherwise (e.g.
	// permanent at home).
	MAC string `toml:"mac" json:"mac"`
	// Quiet (Linux, default on): on networks you have not trusted, nothing
	// that announces this computer leaves the Wi-Fi/cable: multicast,
	// broadcast and the discovery ports (KDE Connect, Syncthing, mDNS,
	// LLMNR, NetBIOS, SSDP). DHCP, DHCPv6 and IPv6 neighbour discovery
	// stay. A [[network]] can say otherwise; trusted ones are not quiet.
	Quiet *bool `toml:"quiet,omitempty" json:"quiet,omitempty"`
	// CaptiveCheck: after every network change, look for a Wi-Fi login
	// page (plain-HTTP request to nmcheck.gnome.org, direct). Default (key
	// missing): on, but off with config_check = "strict" (the opsec level);
	// an explicit true or false always wins. See CaptiveCheckOn.
	CaptiveCheck *bool `toml:"captive_check,omitempty" json:"captive_check,omitempty"`
	// KillSwitch (Windows, default on): block all outgoing traffic that does
	// not come through the Shunt adapter or from the service itself, also
	// while the service is stopped, crashed or not yet started at boot. Only
	// kill_switch = false (or uninstalling) lifts it. Linux always has its
	// own kill switch.
	KillSwitch *bool `toml:"kill_switch,omitempty" json:"kill_switch,omitempty"`
	// BootLockdown (Linux): block the network from early boot until shuntd
	// has applied its rules (shunt-lockdown.service): auto | on | off.
	// "" = auto: on when a default route (daemon or a network profile)
	// does not go out directly, i.e. what is meant for a tunnel must not
	// leave in clear text before shuntd runs.
	BootLockdown string `toml:"boot_lockdown,omitempty" json:"boot_lockdown,omitempty"`
	// ClockCheck (Windows, off by default): every 10 minutes ask a few web
	// servers for the time through the default route and warn when the
	// system clock is more than 90 s off (WireGuard handshakes and
	// certificate checks fail). Linux always does this check.
	ClockCheck bool `toml:"clock_check,omitempty" json:"clock_check,omitempty"`
	// PanicKill (default off): switching panic mode on also ends every
	// program running in a tunnel group (apps with a tunnel rule, `shunt run
	// --via`). The network is blocked first. Lifting panic does not restart
	// them.
	PanicKill bool `toml:"panic_kill,omitempty" json:"panic_kill,omitempty"`
	// TCPTimestamps (Linux): "" or "keep" leaves the system setting; "off"
	// switches TCP timestamps off while shuntd runs (the system value comes
	// back when it stops). Timestamps tell a neighbour on a foreign network
	// how long this machine has been up (uptime fingerprint, also to
	// recognise it again); tunnel traffic is not affected, only what leaves
	// directly.
	TCPTimestamps string `toml:"tcp_timestamps,omitempty" json:"tcp_timestamps,omitempty"`
	// ConfigCheck: how strict the security check of the config is (`shunt
	// check`, the findings in the UI): "" or "normal"; "strict" (the opsec
	// level sets it) raises every finding one level and makes the hints
	// that matter for leaving no traces findings of their own: an OpenVPN
	// file without tls-crypt, DNS that can go past the tunnel, everything
	// else going direct, rules that send traffic direct. Linux: with
	// "strict" the eBPF start guard holds (refuses) the first sockets of
	// programs it cannot mark exactly (engine.Plan.StartGuard).
	ConfigCheck string `toml:"config_check,omitempty" json:"config_check,omitempty"`
}

// Config check modes (daemon.config_check).
const (
	CheckNormal = "normal"
	CheckStrict = "strict"
)

// StrictCheck reports whether daemon.config_check is "strict".
func (d Daemon) StrictCheck() bool { return d.ConfigCheck == CheckStrict }

// CaptiveCheckOn reports whether shuntd looks for Wi-Fi login pages: an
// explicit captive_check wins; without it the check is on, except with the
// strict config check (the opsec level), where the plain-HTTP request that
// goes past the tunnels is left out.
func (d Daemon) CaptiveCheckOn() bool {
	if d.CaptiveCheck != nil {
		return *d.CaptiveCheck
	}
	return !d.StrictCheck()
}

// QuietFor reports whether the quiet mode (no discovery, multicast or
// broadcast out of the uplinks) is on while on network ("" = a network
// without profile). A profile's own quiet setting wins; otherwise a trusted
// profile (see Trusted) is not quiet and everything else follows daemon.quiet
// (default on).
func (c *Config) QuietFor(network string) bool {
	n := c.networkNamed(network)
	if n != nil && n.Quiet != nil {
		return *n.Quiet
	}
	if n != nil && n.Trusted() {
		return false
	}
	return c.Daemon.Quiet == nil || *c.Daemon.Quiet
}

func (c *Config) networkNamed(name string) *Network {
	if name == "" {
		return nil
	}
	for i := range c.Networks {
		if c.Networks[i].Name == name {
			return &c.Networks[i]
		}
	}
	return nil
}

// Trusted reports whether the profile marks a network as one you know:
// incoming connections allowed (lan | open), the host name sent, or the
// real MAC address used.
func (n Network) Trusted() bool {
	return n.Inbound == InboundLAN || n.Inbound == InboundOpen ||
		n.DHCPHostname == HostnameSend || n.MAC == MACPermanent
}

// KillSwitchOn reports whether the Windows kill switch is wanted (unset = on).
func (d Daemon) KillSwitchOn() bool { return d.KillSwitch == nil || *d.KillSwitch }

// BootLockdownOn reports whether shunt-lockdown should block the network at
// boot (see Daemon.BootLockdown).
func (c *Config) BootLockdownOn() bool {
	switch c.Daemon.BootLockdown {
	case "on":
		return true
	case "off":
		return false
	}
	routes := []string{c.Daemon.DefaultRoute}
	for _, n := range c.Networks {
		routes = append(routes, n.DefaultRoute)
	}
	for _, r := range routes {
		if r != "" && r != "direct" && !strings.HasPrefix(r, "link:") {
			return true
		}
	}
	return false
}

// DNS configures the per-route DNS proxy.
type DNS struct {
	// Disabled turns DNS routing off (not recommended: DNS then leaks
	// through whatever resolver the system uses).
	Disabled bool `toml:"disabled,omitempty" json:"disabled,omitempty"`
	// Disguise (WireGuard, experimental): filler packets before each
	// handshake (internal/disguise). On Linux the tunnel then runs in
	// wireguard-go instead of the kernel.
	Disguise bool `toml:"disguise,omitempty" json:"disguise,omitempty"`
	// Direct names the upstream for the direct route. Empty means the
	// system's resolvers (from systemd-resolved or /etc/resolv.conf).
	Direct string `toml:"direct,omitempty" json:"direct,omitempty"`
	// Fallback names an upstream that is asked (over the same route) when the
	// route's own server does not answer, e.g. "google" for 8.8.8.8. Only
	// used for routes whose servers are public addresses: a private resolver
	// (AdGuard, Pi-hole) is never replaced by a public one behind your back.
	Fallback string `toml:"fallback,omitempty" json:"fallback,omitempty"`
	// AllowDoH / AllowDoT disable the blocking of encrypted DNS that would
	// bypass Shunt (known DoH hosts get NXDOMAIN, port 853 is rejected).
	AllowDoH bool                `toml:"allow_doh,omitempty" json:"allow_doh,omitempty"`
	AllowDoT bool                `toml:"allow_dot,omitempty" json:"allow_dot,omitempty"`
	Upstream map[string]Upstream `toml:"upstream,omitempty" json:"upstream,omitempty"`
}

// Upstream is a DNS server Shunt forwards to.
type Upstream struct {
	// Addr: "1.2.3.4", "udp://1.2.3.4:53", "tcp://…", "tls://1.2.3.4:853",
	// "https://1.2.3.4/dns-query". Hosts must be IP literals: resolving the
	// resolver would need a resolver, and that one would leak.
	Addr string `toml:"addr,omitempty" json:"addr,omitempty"`
	// TLSName is the certificate name for tls:// and https:// upstreams.
	TLSName string `toml:"tls_name,omitempty" json:"tls_name,omitempty"`
}

// Tunnel references a wg-quick file or an OpenVPN client config.
type Tunnel struct {
	Config string `toml:"config,omitempty" json:"config,omitempty"`
	// Driver: auto | kernel | userspace (WireGuard), openvpn, tailscale.
	Driver    string `toml:"driver,omitempty" json:"driver,omitempty"`
	Interface string `toml:"interface,omitempty" json:"interface,omitempty"`
	// DNS names the upstream used for this tunnel. Empty means the DNS=
	// servers from the wg-quick file (or the ones an OpenVPN server
	// pushes), queried through the tunnel.
	DNS string `toml:"dns" json:"dns"`
	// Auth (OpenVPN): file with username and password, one per line.
	Auth string `toml:"auth,omitempty" json:"auth,omitempty"`
	// Via makes this tunnel a second hop: its encrypted packets travel
	// through that tunnel ("tunnel:<name>") instead of the local network.
	Via string `toml:"via,omitempty" json:"via,omitempty"`
	// AllowLAN: this route's apps reach the networks the machine is
	// directly attached to (printer, NAS, router) past the tunnel.
	// Only private ranges; everything else still goes through the tunnel.
	AllowLAN bool `toml:"allow_lan,omitempty" json:"allow_lan,omitempty"`
	// Disabled keeps the tunnel (files, rules) but does not start it: its
	// route blocks, like a tunnel that is down.
	Disabled bool `toml:"disabled,omitempty" json:"disabled,omitempty"`
	// Disguise (WireGuard, experimental): filler packets before each
	// handshake (internal/disguise). On Linux the tunnel then runs in
	// wireguard-go instead of the kernel.
	Disguise bool `toml:"disguise,omitempty" json:"disguise,omitempty"`
	// DNSFilter: filter level for this tunnel's route ("" = dns_filter.default).
	DNSFilter string `toml:"dns_filter,omitempty" json:"dns_filter,omitempty"`
	// Socks: a SOCKS5 proxy on this loopback address ("127.0.0.1:1080")
	// whose connections leave through this tunnel (names are resolved
	// inside it). Empty = off.
	Socks string `toml:"socks,omitempty" json:"socks,omitempty"`
	// SocksUsers: only programs of these users (names or numeric UIDs)
	// may use the SOCKS exit; empty = every local user. Programs the app
	// firewall holds and programs whose rule blocks them never may.
	// Linux only (enforced in nft); other systems do not restrict it.
	SocksUsers []string `toml:"socks_users,omitempty" json:"socks_users,omitempty"`
	// Tor (driver = "tor"): Bridges are bridge lines as in the Tor Browser
	// ("obfs4 1.2.3.4:443 FINGERPRINT cert=… iat-mode=0") or the words
	// obfs4, snowflake, meek for the built-in sets; Isolate says
	// what gets its own circuits: "app" (default; per rule, not per program:
	// apps of one rule share circuits, apps of different rules do not),
	// "destination" or "none".
	Bridges []string `toml:"bridges,omitempty" json:"bridges,omitempty"`
	Isolate string   `toml:"isolate,omitempty" json:"isolate,omitempty"`
	// Inbound: what may come in through this tunnel while the inbound
	// protection is on: closed | lan | open ("" = closed, the far end of a
	// tunnel is not your network unless you say so, e.g. a tunnel home).
	// InboundAllow: the ports "lan" lets in (nil = inbound.allow).
	Inbound      string   `toml:"inbound,omitempty" json:"inbound,omitempty"`
	InboundAllow []string `toml:"inbound_allow,omitempty" json:"inbound_allow,omitempty"`
}

// IsOpenVPN reports whether the tunnel is run by openvpn.
func (t Tunnel) IsOpenVPN() bool { return t.Driver == "openvpn" }

// IsTor reports whether the tunnel is Tor (a tor process run by shuntd,
// no config file, no interface).
func (t Tunnel) IsTor() bool { return t.Driver == "tor" }

// IsTailscale reports whether the tunnel is a Tailscale/Headscale client
// (tailscaled in its own network namespace, config = a .ts file).
func (t Tunnel) IsTailscale() bool { return t.Driver == "tailscale" }

// Group is a named set of processes, filled via `shunt run --group`.
type Group struct {
	Description string `toml:"description,omitempty" json:"description,omitempty"`
}

// Rule maps selectors to a route. Selectors of different kinds are ANDed,
// entries within one kind are ORed. First matching rule wins.
type Rule struct {
	Name   string   `toml:"name,omitempty" json:"name,omitempty"`
	Group  []string `toml:"group,omitempty" json:"group,omitempty"`
	CIDR   []string `toml:"cidr,omitempty" json:"cidr,omitempty"`
	Port   []string `toml:"port,omitempty" json:"port,omitempty"`
	Domain []string `toml:"domain,omitempty" json:"domain,omitempty"`
	// App selects programs automatically when they start (no `shunt run`
	// needed): "firefox" (process name), "exe:/usr/bin/foo", "flatpak:<app id>".
	App []string `toml:"app,omitempty" json:"app,omitempty"`
	// Args narrows app: the command line must contain one of these, e.g.
	// args = ["-P sm"] to catch one Firefox profile.
	Args  []string `toml:"args,omitempty" json:"args,omitempty"`
	Route string   `toml:"route,omitempty" json:"route,omitempty"`
	// Network limits the rule to these [[network]] profiles (by name);
	// empty = everywhere. A home-LAN rule must not match a foreign Wi-Fi
	// that happens to use the same addresses.
	Network []string `toml:"network,omitempty" json:"network,omitempty"`
	// OverrideExplicit: the rule also applies to programs started in a
	// route on purpose (shunt run --via, menu entries, firewall answers).
	// Default: they keep their route. Nothing overrides the block route.
	OverrideExplicit bool `toml:"override_explicit,omitempty" json:"override_explicit,omitempty"`
	// DNSFilter: filter level for the rule's apps/groups, whatever route
	// they take. Needs app or group. With dns_filter, route may be empty:
	// the apps keep the route other rules give them.
	DNSFilter string `toml:"dns_filter,omitempty" json:"dns_filter,omitempty"`
}

// ActiveOn reports whether the rule applies on network (a [[network]]
// name, "" = no profile matched).
func (r Rule) ActiveOn(network string) bool {
	if len(r.Network) == 0 {
		return true
	}
	for _, n := range r.Network {
		if n == network && network != "" {
			return true
		}
	}
	return false
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,9}$`)

// ValidName reports whether s is usable as tunnel or group name. The length
// limit keeps derived interface names ("sh-<name>") within IFNAMSIZ.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(b))
}

// Parse decodes and validates config text.
func Parse(s string) (*Config, error) {
	var c Config
	md, err := toml.Decode(s, &c)
	if err != nil {
		return nil, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("unknown config keys: %s", strings.Join(keys, ", "))
	}
	// Disguise in foreign networks is on unless the file says otherwise;
	// an explicit "" keeps meaning "leave the profiles alone".
	if !md.IsDefined("daemon", "dhcp_hostname") {
		c.Daemon.DHCPHostname = HostnameNone
	}
	if !md.IsDefined("daemon", "mac") {
		c.Daemon.MAC = MACRandom
	}
	c.applyDefaults()
	return &c, c.Validate()
}

func (c *Config) applyDefaults() {
	if c.Daemon.Socket == "" {
		c.Daemon.Socket = "/run/shunt/shuntd.sock"
	}
	if c.Daemon.DefaultRoute == "" {
		c.Daemon.DefaultRoute = "direct"
	}
	for n, t := range c.Tunnels {
		if t.Driver == "" {
			t.Driver = "auto"
		}
		if t.IsTor() && t.Isolate == "" {
			t.Isolate = "app"
		}
		if t.Interface == "" && !t.IsTor() {
			t.Interface = "sh-" + n
		}
		if t.Via != "" && !strings.Contains(t.Via, ":") {
			t.Via = "tunnel:" + t.Via // via = "laptop" is fine too
		}
		c.Tunnels[n] = t
	}
}

// Validate checks references and syntax of all selectors.
func (c *Config) Validate() error {
	for n, t := range c.Tunnels {
		if !ValidName(n) {
			return fmt.Errorf("tunnel %q: name must match %s", n, nameRe)
		}
		if t.Config == "" && !t.IsTor() {
			return fmt.Errorf("tunnel %q: config path missing", n)
		}
		switch t.Driver {
		case "auto", "kernel", "userspace", "openvpn", "tailscale", "tor":
		default:
			return fmt.Errorf("tunnel %q: unknown driver %q (auto | kernel | userspace | openvpn | tailscale | tor)", n, t.Driver)
		}
		if t.IsTor() {
			if t.Config != "" || t.Auth != "" || t.Interface != "" {
				return fmt.Errorf("tunnel %q: a tor tunnel has no config, auth or interface", n)
			}
			if t.DNS != "" {
				return fmt.Errorf("tunnel %q: a tor tunnel resolves names through Tor; dns is not allowed", n)
			}
			if t.AllowLAN {
				return fmt.Errorf("tunnel %q: allow_lan is not available for tor tunnels", n)
			}
			switch t.Isolate {
			case "app", "destination", "none":
			default:
				return fmt.Errorf("tunnel %q: isolate %q (app | destination | none)", n, t.Isolate)
			}
			for _, b := range t.Bridges {
				if strings.ContainsAny(b, "\r\n") || strings.TrimSpace(b) == "" {
					return fmt.Errorf("tunnel %q: a bridge line is one line", n)
				}
				if f := strings.Fields(b); len(f) == 1 && f[0] != "obfs4" && f[0] != "snowflake" && f[0] != "meek" {
					return fmt.Errorf("tunnel %q: bridge %q: a full bridge line (\"obfs4 1.2.3.4:443 FINGERPRINT cert=…\") or one of obfs4 | snowflake | meek", n, b)
				}
			}
		} else if len(t.Bridges) > 0 || t.Isolate != "" {
			return fmt.Errorf("tunnel %q: bridges and isolate are only for driver = \"tor\"", n)
		}
		if t.Disguise && t.Driver != "auto" && t.Driver != "userspace" {
			if t.Driver == "kernel" {
				return fmt.Errorf("tunnel %q: disguise does not work with driver = \"kernel\" (leave the driver out or use \"userspace\")", n)
			}
			return fmt.Errorf("tunnel %q: disguise is only for WireGuard tunnels", n)
		}
		if t.Auth != "" && !t.IsOpenVPN() {
			return fmt.Errorf("tunnel %q: auth is only for driver = \"openvpn\"", n)
		}
		if t.Via != "" {
			r, err := c.ParseRoute(t.Via)
			if err == nil && r.Kind == RouteTunnel && c.Tunnels[r.Tunnel].IsTor() {
				return fmt.Errorf("tunnel %q: cannot run through the Tor tunnel %q (Tor carries TCP only)", n, r.Tunnel)
			}
			if err != nil || (r.Kind != RouteTunnel && r.Kind != RouteLink) {
				return fmt.Errorf("tunnel %q: via must be \"tunnel:<name>\" or \"link:<%s>\"", n, strings.Join(LinkKinds, "|"))
			}
		}
		if len(t.Interface) > 15 {
			return fmt.Errorf("tunnel %q: interface name too long", n)
		}
		if err := validSocksAddr(t.Socks); err != nil {
			return fmt.Errorf("tunnel %q: socks: %w", n, err)
		}
		for _, u := range t.SocksUsers {
			if u == "" || strings.ContainsAny(u, " \t\n\r\"\\;{}:/") {
				return fmt.Errorf("tunnel %q: socks_users: bad user %q", n, u)
			}
		}
		if len(t.SocksUsers) > 0 && t.Socks == "" {
			return fmt.Errorf("tunnel %q: socks_users needs socks = \"127.0.0.1:<port>\"", n)
		}
		if !validFilterLevel(t.DNSFilter, true) {
			return fmt.Errorf("tunnel %q: dns_filter %q (off | low | normal | paranoid)", n, t.DNSFilter)
		}
		if t.DNS != "" {
			if _, ok := c.DNS.Upstream[t.DNS]; !ok {
				return fmt.Errorf("tunnel %q: unknown dns upstream %q", n, t.DNS)
			}
		}
	}
	seenNet := map[string]bool{}
	for i, n := range c.Networks {
		where := fmt.Sprintf("network %d (%s)", i+1, n.Name)
		if n.Name == "" || seenNet[n.Name] {
			return fmt.Errorf("%s: needs a unique name", where)
		}
		seenNet[n.Name] = true
		if len(n.SSID)+len(n.GatewayMAC) == 0 {
			return fmt.Errorf("%s: needs ssid and/or gateway_mac", where)
		}
		for _, m := range n.GatewayMAC {
			if hw, err := net.ParseMAC(m); err != nil || len(hw) != 6 {
				return fmt.Errorf("%s: invalid gateway_mac %q", where, m)
			}
		}
		// no default_route: the network keeps [daemon] default_route (a
		// network may only set mac, quiet, inbound, …)
		if _, err := c.ParseRoute(n.DefaultRoute); n.DefaultRoute != "" && err != nil {
			return fmt.Errorf("%s: default_route: %w", where, err)
		}
		if _, ok := c.DNS.Upstream[n.DNSDirect]; n.DNSDirect != "" && n.DNSDirect != DNSSystem && !ok {
			return fmt.Errorf("%s: dns_direct: unknown upstream %q (a [dns.upstream] name or %q)", where, n.DNSDirect, DNSSystem)
		}
		if !validFilterLevel(n.DNSFilter, true) {
			return fmt.Errorf("%s: dns_filter %q (off | low | normal | paranoid)", where, n.DNSFilter)
		}
		if !validHostname(n.DHCPHostname) {
			return fmt.Errorf("%s: dhcp_hostname %q (none | send)", where, n.DHCPHostname)
		}
		if n.Class != "" && !defense.Class(n.Class).Valid() {
			return fmt.Errorf("%s: class %q (unknown | unsafe | safe; the old public | trusted | managed still work)", where, n.Class)
		}
		if !validMAC(n.MAC) {
			return fmt.Errorf("%s: mac %q (random | stable | permanent)", where, n.MAC)
		}
	}
	if !validHostname(c.Daemon.DHCPHostname) {
		return fmt.Errorf("daemon.dhcp_hostname %q (none | send)", c.Daemon.DHCPHostname)
	}
	if !validMAC(c.Daemon.MAC) {
		return fmt.Errorf("daemon.mac %q (random | stable | permanent)", c.Daemon.MAC)
	}
	if b := c.Daemon.BootLockdown; b != "" && b != "auto" && b != "on" && b != "off" {
		return fmt.Errorf("daemon.boot_lockdown %q (auto | on | off)", b)
	}
	if v := c.Daemon.TCPTimestamps; v != "" && v != "keep" && v != "off" {
		return fmt.Errorf("daemon.tcp_timestamps %q (keep | off)", v)
	}
	if v := c.Daemon.ConfigCheck; v != "" && v != CheckNormal && v != CheckStrict {
		return fmt.Errorf("daemon.config_check %q (normal | strict)", v)
	}
	validMode := func(m string) bool { return m == "" || m == FirewallOff || m == FirewallAsk || m == FirewallBlock }
	if c.Firewall != nil && !validMode(c.Firewall.Mode) {
		return fmt.Errorf("firewall.mode: %q (off | ask | block)", c.Firewall.Mode)
	}
	for _, n := range c.Networks {
		if !validMode(n.Firewall) {
			return fmt.Errorf("network %q: firewall %q (off | ask | block)", n.Name, n.Firewall)
		}
	}
	if err := c.validateDefense(); err != nil {
		return err
	}
	if err := c.validateInbound(); err != nil {
		return err
	}
	if err := c.checkHops(); err != nil {
		return err
	}
	if err := c.validateFilter(); err != nil {
		return err
	}
	if c.DNS.Direct != "" {
		if _, ok := c.DNS.Upstream[c.DNS.Direct]; !ok {
			return fmt.Errorf("dns.direct: unknown upstream %q", c.DNS.Direct)
		}
	}
	if c.DNS.Fallback != "" {
		if _, ok := c.DNS.Upstream[c.DNS.Fallback]; !ok {
			return fmt.Errorf("dns.fallback: unknown upstream %q", c.DNS.Fallback)
		}
	}
	for n, u := range c.DNS.Upstream {
		if _, err := ParseUpstream(u); err != nil {
			return fmt.Errorf("dns.upstream.%s: %w", n, err)
		}
	}
	for n := range c.Groups {
		if !ValidName(n) {
			return fmt.Errorf("group %q: name must match %s", n, nameRe)
		}
	}
	switch c.Daemon.APIAuth {
	case "", "polkit", "group":
	default:
		return fmt.Errorf("daemon.api_auth: %q (polkit | group)", c.Daemon.APIAuth)
	}
	if _, err := c.ParseRoute(c.Daemon.DefaultRoute); err != nil {
		return fmt.Errorf("daemon.default_route: %w", err)
	}
	for i, r := range c.Rules {
		where := fmt.Sprintf("rule %d (%s)", i+1, r.Name)
		if !validFilterLevel(r.DNSFilter, true) {
			return fmt.Errorf("%s: dns_filter %q (off | low | normal | paranoid)", where, r.DNSFilter)
		}
		if r.DNSFilter != "" && len(r.App)+len(r.Group) == 0 {
			return fmt.Errorf("%s: dns_filter needs app or group (the filter knows programs, not addresses)", where)
		}
		if r.Route == "" && r.DNSFilter != "" {
			if len(r.CIDR)+len(r.Port)+len(r.Domain) > 0 {
				return fmt.Errorf("%s: a rule without route only sets dns_filter: no cidr, port or domain", where)
			}
		} else if _, err := c.ParseRoute(r.Route); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		for _, n := range r.Network {
			found := false
			for _, nw := range c.Networks {
				found = found || nw.Name == n
			}
			if !found {
				return fmt.Errorf("%s: unknown network profile %q (see [[network]])", where, n)
			}
		}
		if len(r.Args) > 0 && len(r.App) == 0 {
			return fmt.Errorf("%s: args needs app", where)
		}
		if len(r.App) > 0 {
			if len(r.Group)+len(r.Domain) > 0 {
				return fmt.Errorf("%s: app cannot be combined with group or domain", where)
			}
			for _, a := range r.App {
				if _, err := ParseAppSel(a); err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
			}
		}
		if len(r.Group)+len(r.CIDR)+len(r.Port)+len(r.Domain)+len(r.App) == 0 {
			return fmt.Errorf("%s: no selector", where)
		}
		if len(r.Domain) > 0 {
			if c.DNS.Disabled {
				return fmt.Errorf("%s: domain rules need DNS routing (dns.disabled = true)", where)
			}
			// The DNS proxy only knows the route a query came from, not the
			// group, and domain + cidr would be ambiguous (AND or OR?).
			if len(r.Group)+len(r.CIDR) > 0 {
				return fmt.Errorf("%s: domain can only be combined with port", where)
			}
			for _, d := range r.Domain {
				if NormalizeDomain(d) == "" {
					return fmt.Errorf("%s: invalid domain %q", where, d)
				}
			}
		}
		for _, g := range r.Group {
			if _, ok := c.Groups[g]; !ok {
				return fmt.Errorf("%s: unknown group %q", where, g)
			}
		}
		for _, s := range r.CIDR {
			if _, err := ParseCIDR(s); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
		for _, s := range r.Port {
			if _, err := ParsePort(s); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
	}
	return c.validateGateway()
}

// checkHops rejects via chains that loop.
func (c *Config) checkHops() error {
	for n := range c.Tunnels {
		seen := map[string]bool{n: true}
		for cur := n; c.Tunnels[cur].Via != ""; {
			cur = strings.TrimPrefix(c.Tunnels[cur].Via, "tunnel:")
			if seen[cur] {
				return fmt.Errorf("tunnel %q: via chain loops back to %q", n, cur)
			}
			seen[cur] = true
		}
	}
	return nil
}

// RouteKind is the type of a route.
type RouteKind int

const (
	RouteDirect RouteKind = iota
	RouteBlock
	RouteTunnel
	// RouteLink leaves through one kind of network connection (Wi-Fi,
	// cable, mobile) without a tunnel – blocked while it is not connected.
	RouteLink
)

// LinkKinds are the connection kinds a link route can name, in route order.
var LinkKinds = []string{"wifi", "ethernet", "mobile"}

// Route is a parsed route reference.
type Route struct {
	Kind   RouteKind
	Tunnel string
	Link   string // RouteLink: one of LinkKinds
}

func (r Route) String() string {
	switch r.Kind {
	case RouteBlock:
		return "block"
	case RouteTunnel:
		return "tunnel:" + r.Tunnel
	case RouteLink:
		return "link:" + r.Link
	}
	return "direct"
}

// ParseRoute parses "direct", "block" or "tunnel:<name>".
func (c *Config) ParseRoute(s string) (Route, error) {
	switch s {
	case "direct":
		return Route{Kind: RouteDirect}, nil
	case "block":
		return Route{Kind: RouteBlock}, nil
	}
	if n, ok := strings.CutPrefix(s, "tunnel:"); ok {
		if _, exists := c.Tunnels[n]; !exists {
			return Route{}, fmt.Errorf("unknown tunnel %q", n)
		}
		return Route{Kind: RouteTunnel, Tunnel: n}, nil
	}
	if k, ok := strings.CutPrefix(s, "link:"); ok {
		if !slices.Contains(LinkKinds, k) {
			return Route{}, fmt.Errorf("unknown connection %q (%s)", k, strings.Join(LinkKinds, " | "))
		}
		return Route{Kind: RouteLink, Link: k}, nil
	}
	return Route{}, fmt.Errorf("invalid route %q (direct | block | tunnel:<name> | link:<%s>)", s, strings.Join(LinkKinds, "|"))
}

// Routes returns every route the config can produce, in stable order:
// direct, block, tunnels sorted by name, then the link routes.
func (c *Config) Routes() []Route {
	rs := []Route{{Kind: RouteDirect}, {Kind: RouteBlock}}
	names := make([]string, 0, len(c.Tunnels))
	for n := range c.Tunnels {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		rs = append(rs, Route{Kind: RouteTunnel, Tunnel: n})
	}
	for _, k := range LinkKinds {
		rs = append(rs, Route{Kind: RouteLink, Link: k})
	}
	return rs
}

// ParseCIDR accepts a prefix or a bare address.
func ParseCIDR(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// PortSel is a protocol plus port range.
type PortSel struct {
	Proto    string // tcp | udp
	From, To uint16
}

// ParsePort parses "tcp/22" or "udp/6881-6889".
func ParsePort(s string) (PortSel, error) {
	proto, rng, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return PortSel{}, fmt.Errorf("invalid port %q (want tcp/N or udp/N-M)", s)
	}
	lo, hi, isRange := strings.Cut(rng, "-")
	from, err1 := strconv.ParseUint(lo, 10, 16)
	to := from
	var err2 error
	if isRange {
		to, err2 = strconv.ParseUint(hi, 10, 16)
	}
	if err1 != nil || err2 != nil || from == 0 || to < from {
		return PortSel{}, fmt.Errorf("invalid port %q", s)
	}
	return PortSel{Proto: proto, From: uint16(from), To: uint16(to)}, nil
}

// NormalizeDomain lowercases, strips a leading "*." and the trailing dot.
// A rule for "example.com" also covers all its subdomains. Returns "" if
// the name is not usable.
func NormalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.ContainsAny(d, " /*\\\"") || len(d) > 253 {
		return ""
	}
	return d
}

// UpstreamSpec is a parsed upstream address.
type UpstreamSpec struct {
	Proto   string         // udp | tcp | tls | https
	Addr    netip.AddrPort // server
	Path    string         // https only
	TLSName string
}

// ParseUpstream parses an Upstream.
func ParseUpstream(u Upstream) (UpstreamSpec, error) {
	s := u.Addr
	proto := "udp"
	if p, rest, ok := strings.Cut(s, "://"); ok {
		proto, s = p, rest
	}
	path := ""
	if proto == "https" {
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s, path = s[:i], s[i:]
		}
		if path == "" {
			path = "/dns-query"
		}
	}
	defPort := map[string]uint16{"udp": 53, "tcp": 53, "tls": 853, "https": 443}[proto]
	if defPort == 0 {
		return UpstreamSpec{}, fmt.Errorf("unknown protocol %q", proto)
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, aerr := netip.ParseAddr(strings.Trim(s, "[]"))
		if aerr != nil {
			return UpstreamSpec{}, fmt.Errorf("%q: host must be an IP address", u.Addr)
		}
		ap = netip.AddrPortFrom(a, defPort)
	}
	if (proto == "tls" || proto == "https") && u.TLSName == "" {
		return UpstreamSpec{}, fmt.Errorf("%q: tls_name is required for %s", u.Addr, proto)
	}
	return UpstreamSpec{Proto: proto, Addr: ap, Path: path, TLSName: u.TLSName}, nil
}

// AppSel selects processes by name, executable path or Flatpak app id.
type AppSel struct {
	Kind  string // name | exe | flatpak
	Value string
}

func (a AppSel) String() string {
	if a.Kind == "name" {
		return a.Value
	}
	return a.Kind + ":" + a.Value
}

// winPathRe: an absolute Windows path (drive letter, e.g. exe:C:\Tools\x.exe).
var winPathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

var flatpakIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ParseAppSel parses "firefox", "exe:/usr/bin/foo" or "flatpak:org.x.Y".
func ParseAppSel(s string) (AppSel, error) {
	switch {
	case strings.HasPrefix(s, "exe:"):
		v := strings.TrimPrefix(s, "exe:")
		if !strings.HasPrefix(v, "/") && !winPathRe.MatchString(v) {
			return AppSel{}, fmt.Errorf("app %q: exe path must be absolute", s)
		}
		return AppSel{Kind: "exe", Value: v}, nil
	case strings.HasPrefix(s, "flatpak:"):
		v := strings.TrimPrefix(s, "flatpak:")
		if !flatpakIDRe.MatchString(v) {
			return AppSel{}, fmt.Errorf("app %q: invalid flatpak id", s)
		}
		return AppSel{Kind: "flatpak", Value: v}, nil
	}
	if s == "" || strings.ContainsAny(s, "/:") || len(s) > 255 {
		return AppSel{}, fmt.Errorf("app %q: use a process name, exe:/path or flatpak:<id>", s)
	}
	return AppSel{Kind: "name", Value: s}, nil
}

// Encode writes the config as TOML. Values equal to the built-in defaults
// are left out so the file stays readable. Comments are not preserved.
func (c *Config) Encode() ([]byte, error) {
	cp := *c
	if cp.Daemon.Socket == "/run/shunt/shuntd.sock" {
		cp.Daemon.Socket = ""
	}
	cp.Tunnels = map[string]Tunnel{}
	for n, t := range c.Tunnels {
		if t.Interface == "sh-"+n {
			t.Interface = ""
		}
		if t.Driver == "auto" {
			t.Driver = ""
		}
		cp.Tunnels[n] = t
	}
	var b strings.Builder
	b.WriteString("# The Shunt configuration - saved by the Shunt UI.\n# (Comments are not kept when saving from the form editor.)\n\n")
	if err := toml.NewEncoder(&b).Encode(cp); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// validSocksAddr accepts "" or a loopback host:port; the proxy is never
// opened to the network.
func validSocksAddr(a string) error {
	if a == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return fmt.Errorf("%q: want 127.0.0.1:<port>", a)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%q: bad port", a)
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		return fmt.Errorf("%q: only a loopback address (127.0.0.1 or ::1)", a)
	}
	return nil
}
