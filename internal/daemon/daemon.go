// Package daemon wires config, engine and the Linux backend together and
// serves the API.
package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/api"
	"github.com/Bob-Nixkoenner/the_shunt/internal/appwatch"
	"github.com/Bob-Nixkoenner/the_shunt/internal/blocklist"
	"github.com/Bob-Nixkoenner/the_shunt/internal/captive"
	"github.com/Bob-Nixkoenner/the_shunt/internal/check"
	"github.com/Bob-Nixkoenner/the_shunt/internal/clockcheck"
	"github.com/Bob-Nixkoenner/the_shunt/internal/config"
	"github.com/Bob-Nixkoenner/the_shunt/internal/defense"
	"github.com/Bob-Nixkoenner/the_shunt/internal/dhcphost"
	"github.com/Bob-Nixkoenner/the_shunt/internal/dnsproxy"
	"github.com/Bob-Nixkoenner/the_shunt/internal/engine"
	"github.com/Bob-Nixkoenner/the_shunt/internal/firewall"
	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/links"
	"github.com/Bob-Nixkoenner/the_shunt/internal/netdetect"
	"github.com/Bob-Nixkoenner/the_shunt/internal/override"
	"github.com/Bob-Nixkoenner/the_shunt/internal/ovpnconf"
	"github.com/Bob-Nixkoenner/the_shunt/internal/racebpf"
	"github.com/Bob-Nixkoenner/the_shunt/internal/routing"
	"github.com/Bob-Nixkoenner/the_shunt/internal/sockets"
	"github.com/Bob-Nixkoenner/the_shunt/internal/socks"
	"github.com/Bob-Nixkoenner/the_shunt/internal/stats"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tsconf"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tunnel"
	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
)

// Daemon is the running shuntd.
type Daemon struct {
	ConfigPath string
	Log        *slog.Logger
	Version    string // build version, reported in the status
	// Backend enforces plans on this platform (nil: DefaultBackend).
	Backend Backend

	// startRestored: starts that failed before the start guard put the
	// previous config back (0 = it did not); see startguard.go
	startRestored int

	mu        sync.Mutex
	cfg       *config.Config
	plan      *engine.Plan
	prep      *Prepared
	cg        firewall.CGroups
	tunnels   map[string]tunnel.Device
	specHash  map[string]string
	tunErrors map[string]string
	tsSetup   []string // Tailscale tunnels blocked only for want of the systemd drop-in
	panic     bool
	proxy     *dnsproxy.Proxy
	socks     *socks.Manager // SOCKS5 exits of tunnels with `socks` set
	torProxy  torProxy       // transparent proxies of the Tor routes
	// resolvedWarned: the systemd-resolved protections last warned about
	// (direct DNS through the system resolvers bypasses them, L-13)
	resolvedWarned string
	// sockets names the programs behind sockets (DNS blocks per app, open ports).
	sockets     sockets.Resolver
	filter      *blocklist.Manager
	def         defenseState // see defense.go
	watcher     AppWatcher
	startWarned bool       // the eBPF start guard failed (logged once)
	startLogged bool       // the eBPF start guard loaded (logged once)
	startErr    error      // why the eBPF start guard is not loaded (status note)
	saveMu      sync.Mutex // serializes config writes
	mv          mullvadState
	sleepMu     sync.Mutex
	sleepers    map[string]*sleeper // tunnels asleep (memory only)
	dnsUps      dnsproxy.RouteUpstreams
	// pushed holds the DNS servers OpenVPN servers pushed ([]netip.Addr per
	// tunnel name); read by the DNS proxy without d.mu.
	pushed sync.Map
	// tunEvents: an OpenVPN tunnel connected or disconnected.
	tunEvents chan struct{}
	netInfo   netdetect.Info
	// links: the connected Wi-Fi/cable/mobile interfaces (link routes);
	// linkDNS holds their DNS servers ([]netip.Addr per kind), read by
	// the DNS proxy without d.mu.
	links    links.State
	linkDNS  sync.Map
	netRetry bool // a profile switch failed: retry on the next network tick
	// routeSoft: routes that could not be copied yet (retried every tick)
	routeSoft     string
	tsOrig        string // system tcp_timestamps before we switched it off
	rulesRestored int    // times checkRules had to put the firewall rules back
	// clock check through the default route (see runClockCheck)
	clockOff time.Duration
	clockSet bool
	restart  chan struct{}

	fw *firewall.Manager
	// ignore: the warnings the user hid (check/ignore.go)
	ignore *check.IgnoreList

	captive, captiveURL string
	captiveAt           time.Time // last probe
	probing             bool

	ov       override.State // timed pass (panic stays in the backend)
	torAll   string         // tunnel the tor-all switch sends everything through
	torLoad  bool           // torAll was read from its file
	emergAt  time.Time      // last look at the relay list (tor-all)
	emergOn  bool           // the strict tor-all table is in place
	emergKey string         // relay list of the rules in place
	passing  bool           // the plan in place was built for a pass

	health     map[string]*health.Monitor // per tunnel, see health.go
	healthBusy bool
	// counting table of direct/LAN traffic (ways.go): loaded for this key
	waysKey    string
	waysWarned bool
	book       *stats.Book // traffic totals, opened by checkHealth
}

// ErrRestart: Run ended because a restart was requested through the API;
// shuntd exits non-zero so systemd (Restart=on-failure) starts it again.
var ErrRestart = errors.New("restart requested")

// Prepared is the result of loading config and tunnel files.
type Prepared struct {
	Config *config.Config
	Plan   *engine.Plan
	Confs  map[string]*wgconf.Config
	OVPN   map[string]*ovpnconf.Config
	TS     map[string]*tsconf.Config
	// AuthFiles: absolute username/password file per OpenVPN tunnel.
	AuthFiles map[string]string
	Hashes    map[string]string
	Ruleset   string
	// EmergKey identifies the relay list tor-all's strict rules were built from.
	EmergKey string
	// EmergOn: the ruleset carries the strict tor-all table (checkRules watches it).
	EmergOn bool
	// EmergDst: where the tor process may connect in the strict table.
	EmergDst []netip.Prefix
	// DNS upstreams per route name, and problems worth telling the user.
	DNSUpstreams map[string][]config.UpstreamSpec
	// DirectSystem: the direct route uses the system resolvers, re-read
	// whenever resolv.conf changes (not in DNSUpstreams).
	DirectSystem bool
	Notes        []check.Finding // warnings of the daemon (translatable, see check.Note)
	// Findings: what the config check (package check) says about the config.
	Findings []check.Finding
	// Network is the matched [[network]] ("" = none: daemon.default_route).
	Network string
}

// Prepare loads everything and compiles the plan without touching the system.
func Prepare(path, cgroupRoot string) (*Prepared, error) {
	return PrepareOn(path, cgroupRoot, Env{Links: links.Current(), Backend: DefaultBackend()})
}

// Env is what a config is prepared for.
type Env struct {
	// Net is the network we are on: a matching [[network]] replaces the
	// default route (nil: none).
	Net *netdetect.Info
	// Links are the connected Wi-Fi/cable/mobile interfaces (link routes).
	Links links.State
	// Backend renders the plan into the platform's ruleset.
	Backend Backend
	// Pass: a timed pass runs (internal/override): every route is direct.
	Pass bool
	// TorAll: the Tor tunnel everything goes through (emergency switch,
	// see Daemon.setTorAll); "" = off.
	TorAll string
	// Sleep: tunnels switched off for a while (memory only, see
	// Daemon.setTunnelState). They count as disabled: their routes block.
	Sleep map[string]bool
}

// PrepareOn is Prepare for the environment env.
func PrepareOn(path, cgroupRoot string, env Env) (*Prepared, error) {
	net, ls := env.Net, env.Links
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if c.Daemon.CgroupRoot != "" {
		cgroupRoot = c.Daemon.CgroupRoot
	}
	if len(env.Sleep) > 0 {
		ts := make(map[string]config.Tunnel, len(c.Tunnels))
		for n, t := range c.Tunnels {
			t.Disabled = t.Disabled || env.Sleep[n]
			ts[n] = t
		}
		c.Tunnels = ts
	}
	p := &Prepared{Config: c, Confs: map[string]*wgconf.Config{}, OVPN: map[string]*ovpnconf.Config{}, TS: map[string]*tsconf.Config{}, AuthFiles: map[string]string{}, Hashes: map[string]string{}}
	infos := map[string]engine.TunnelInfo{}
	abs := func(f string) string {
		if !filepath.IsAbs(f) {
			f = filepath.Join(filepath.Dir(path), f)
		}
		return f
	}
	for name, t := range c.Tunnels {
		if t.IsTor() {
			// no file, no interface: tor runs under shuntd (see torRoute)
			p.Hashes[name] = fmt.Sprintf("tor|%s|%s|%s", t.Isolate, t.Via, strings.Join(t.Bridges, "\n"))
			infos[name] = engine.TunnelInfo{Tor: true}
			continue
		}
		cp := abs(t.Config)
		if err := checkSecretFile(cp); err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", name, err)
		}
		raw, err := os.ReadFile(cp)
		if err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", name, err)
		}
		hash := fmt.Sprintf("%x|%s|%s|%s", sha256.Sum256(raw), t.Driver, t.Interface, t.Via)
		if t.IsTailscale() {
			tc, err := tsconf.ParseFile(cp)
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			_, peer := tunnel.TailscaleAddrs(name)
			p.TS[name] = tc
			p.Hashes[name] = hash
			// IPv6 stays blocked: the veth carries IPv4 only.
			infos[name] = engine.TunnelInfo{Iface: t.Interface, HasV4: true, AllowedIPs: tc.Prefixes(), Gateway: peer, Forward: true}
			continue
		}
		if t.IsOpenVPN() {
			oc, err := ovpnconf.ParseFile(cp)
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			if t.Auth != "" {
				af := abs(t.Auth)
				if err := checkSecretFile(af); err != nil {
					return nil, fmt.Errorf("tunnel %q: %w", name, err)
				}
				ab, err := os.ReadFile(af)
				if err != nil {
					return nil, fmt.Errorf("tunnel %q: %w", name, err)
				}
				p.AuthFiles[name] = af
				hash += fmt.Sprintf("|%x", sha256.Sum256(ab))
			} else if oc.NeedsAuth {
				return nil, fmt.Errorf("tunnel %q: the server wants a username and password: auth = \"<file>\" (username and password on two lines, mode 600)", name)
			}
			for _, f := range oc.Files {
				if b, err := os.ReadFile(f); err == nil {
					hash += fmt.Sprintf("|%x", sha256.Sum256(b))
				}
			}
			p.OVPN[name] = oc
			p.Hashes[name] = hash
			// Addresses come from the server; routing checks which
			// families the interface really has.
			infos[name] = engine.TunnelInfo{Iface: t.Interface, HasV4: true, HasV6: true,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
			continue
		}
		wc, err := wgconf.ParseFile(cp)
		if err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", name, err)
		}
		p.Confs[name] = wc
		if t.Disguise {
			hash += "|disguise"
		}
		p.Hashes[name] = hash
		ti := engine.TunnelInfo{Iface: t.Interface, HasV4: wc.HasIPv4(), HasV6: wc.HasIPv6()}
		for _, a := range wc.Addresses {
			ti.Addrs = append(ti.Addrs, a.Addr())
		}
		for _, peer := range wc.Peers {
			ti.AllowedIPs = append(ti.AllowedIPs, peer.AllowedIPs...)
		}
		infos[name] = ti
	}
	eff := c
	if net != nil {
		if n := c.MatchNetwork(net.SSID, net.GatewayMAC); n != nil {
			cc := *c
			if n.DefaultRoute != "" {
				cc.Daemon.DefaultRoute = n.DefaultRoute
			}
			switch n.DNSDirect {
			case "":
			case config.DNSSystem:
				cc.DNS.Direct = ""
			default:
				cc.DNS.Direct = n.DNSDirect
			}
			eff, p.Network = &cc, n.Name
		}
	}
	torAll := ""
	if env.TorAll != "" {
		if tt, ok := c.Tunnels[env.TorAll]; ok && tt.IsTor() && !tt.Disabled {
			// everything through Tor: default route, network profile, every
			// rule with a route (blocks stay blocks). Programs started in
			// another route on purpose follow below, once the plan exists.
			torAll = env.TorAll
			cc := *eff
			cc.Daemon.DefaultRoute = "tunnel:" + torAll
			cc.Rules = append([]config.Rule(nil), eff.Rules...)
			for i := range cc.Rules {
				if r := cc.Rules[i].Route; r != "" && r != "block" {
					cc.Rules[i].Route = "tunnel:" + torAll
				}
			}
			if cc.GatewayOn() {
				// devices behind this machine are cut off until tor-all
				// ends (stage 2 sends them through Tor)
				gw := *cc.Gateway
				gw.Group = append([]config.GatewayGroup(nil), gw.Group...)
				for i := range gw.Group {
					gw.Group[i].Route = "block"
				}
				cc.Gateway = &gw
			}
			eff = &cc
			p.Notes = append(p.Notes, check.Note("tor.all", "tor-all: everything goes through the Tor tunnel \"{name}\" (shunt tor-all off ends it)", "name", torAll))
		} else {
			p.Notes = append(p.Notes, check.Note("tor.allbad", "tor-all names \"{name}\", which is not a running Tor tunnel: the switch is ignored (shunt tor-all off clears it)", "name", env.TorAll))
		}
	}
	if env.Pass {
		// everything direct: default, network profile and every rule (block
		// too) - for a few minutes only, see Daemon.pass
		cc := *eff
		cc.Daemon.DefaultRoute = "direct"
		cc.Rules = append([]config.Rule(nil), eff.Rules...)
		for i := range cc.Rules {
			if cc.Rules[i].Route != "" {
				cc.Rules[i].Route = "direct"
			}
		}
		eff = &cc
		p.Notes = append(p.Notes, check.Note("pass", "Pass: everything goes direct, past tunnels and blocks, until it ends."))
	}
	ifaces := map[string]string{}
	for k, l := range ls {
		ifaces[k] = l.Name
	}
	p.Plan, err = engine.CompileOn(eff, cgroupRoot, infos, p.Network, ifaces)
	if err != nil {
		return nil, err
	}
	if torAll != "" {
		tr := p.Plan.RouteByName("tunnel:" + torAll)
		for i := range p.Plan.Rules {
			ru := &p.Plan.Rules[i]
			// `shunt run --via X` groups keep their route otherwise; the login browser
			// (own route, not in Plan.Routes) and blocks stay
			if ru.Route != nil && ru.Route != tr && ru.Route.Kind != config.RouteBlock && !ru.Route.Captive && strings.HasPrefix(ru.Name, "via:") {
				ru.Route = tr
			}
		}
	}
	for _, r := range usedLinks(eff, p.Plan) {
		if ifaces[r] == "" {
			p.Notes = append(p.Notes, check.Note("link.down", "Route link:{route} is used, but no {link} connection is up: its traffic is blocked until it is.", "route", r, "link", linkLabel(r)))
		}
	}
	if env.Backend == nil {
		return nil, errors.New("no backend for this platform")
	}
	p.Ruleset, err = env.Backend.Render(p.Plan)
	if err != nil {
		return nil, err
	}
	if x := emergencyScript(env.Backend, p, torAll); x != "" {
		p.Ruleset += "\n" + x
		p.EmergOn = torAll != ""
	}
	if p.Plan.DNS {
		p.prepareDNS(eff)
	} // DNS routing off: the config check says so (dns.off)
	p.Findings = check.Config(c, check.Env{OVPN: func(n string) *ovpnconf.Config { return p.OVPN[n] }})
	return p, nil
}

// addDNSFallback appends dns.fallback to every route whose own servers are all
// public addresses (and do not already contain it).
func (p *Prepared) addDNSFallback(c *config.Config) {
	if c.DNS.Fallback == "" {
		return
	}
	fb, err := config.ParseUpstream(c.DNS.Upstream[c.DNS.Fallback])
	if err != nil {
		return // validated
	}
	for route, specs := range p.DNSUpstreams {
		public := len(specs) > 0
		for _, s := range specs {
			a := s.Addr.Addr()
			public = public && a.IsGlobalUnicast() && !a.IsPrivate()
			if s == fb {
				public = false // already there
			}
		}
		if public {
			p.DNSUpstreams[route] = append(specs, fb)
		}
	}
}

// prepareDNS works on c, the config in effect (a network profile may
// change dns.direct).
func (p *Prepared) prepareDNS(c *config.Config) {
	p.DNSUpstreams = map[string][]config.UpstreamSpec{}
	if c.DNS.Direct != "" {
		u, _ := config.ParseUpstream(c.DNS.Upstream[c.DNS.Direct]) // validated
		p.DNSUpstreams["direct"] = []config.UpstreamSpec{u}
	} else {
		p.DirectSystem = true
	}
	for name, t := range c.Tunnels {
		route := "tunnel:" + name
		if t.DNS != "" {
			u, _ := config.ParseUpstream(c.DNS.Upstream[t.DNS])
			p.DNSUpstreams[route] = []config.UpstreamSpec{u}
			continue
		}
		if t.IsOpenVPN() || t.IsTor() {
			continue // what the server pushes / Tor's DNSPort (see Daemon.upstreams)
		}
		if t.IsTailscale() {
			// tailscaled's resolver: MagicDNS names, the tailnet's nameservers
			p.DNSUpstreams[route] = []config.UpstreamSpec{{Proto: "udp", Addr: netip.AddrPortFrom(tunnel.TailscaleDNS, 53)}}
			continue
		}
		for _, d := range p.Confs[name].DNS {
			if a, err := netip.ParseAddr(d); err == nil {
				p.DNSUpstreams[route] = append(p.DNSUpstreams[route], config.UpstreamSpec{Proto: "udp", Addr: netip.AddrPortFrom(a, 53)})
			}
		}
		if len(p.DNSUpstreams[route]) == 0 {
			p.Notes = append(p.Notes, check.Note("tunnel.nodns", "Tunnel “{tunnel}” has no DNS server (DNS= in its config or dns = \"<upstream>\"): its apps cannot resolve names.", "tunnel", name))
		}
	}
	p.addDNSFallback(c)
	if d := c.Filter().Duplicates(); len(d) > 0 { // harmless: every list is loaded once
		p.Notes = append(p.Notes, check.Note("filter.redundant", "dns_filter: {n} redundant list entries (e.g. {example}); Configure → DNS filter → Tidy lists removes them.", "n", strconv.Itoa(len(d)), "example", d[0]))
	}
	// Domain rules trust the DNS server of their route: on a foreign network a
	// plain-DNS "direct" resolver could answer with any IP and so pull other
	// traffic out of a tunnel. Encrypted upstreams can't be tampered with.
	directPlain := c.DNS.Direct == ""
	if !directPlain {
		u, _ := config.ParseUpstream(c.DNS.Upstream[c.DNS.Direct])
		directPlain = u.Proto == "udp" || u.Proto == "tcp"
	}
	for _, r := range p.Plan.DomainRules() {
		if r.Route.Kind == config.RouteDirect && directPlain && len(c.Tunnels) > 0 {
			p.Notes = append(p.Notes, check.Note("rule.plaindns", "Rule “{rule}” routes domains to direct using plain DNS: a hostile network could answer with other IPs and pull that traffic out of the tunnel. Use an encrypted dns.direct (tls:// or https://) when travelling.", "rule", r.Name))
			break
		}
	}
	if nsswitchUsesResolved() {
		p.Notes = append(p.Notes, check.Note("nsswitch", "/etc/nsswitch.conf uses 'resolve' (systemd-resolved via varlink): those lookups bypass per-route DNS. Fix: sudo shuntd fix-nsswitch"))
	}
}

// nsswitchUsesResolved reports whether glibc asks systemd-resolved directly
// (nss-resolve) instead of through port 53.
func nsswitchUsesResolved() bool {
	b, err := os.ReadFile("/etc/nsswitch.conf")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "hosts:" {
			for _, x := range f[1:] {
				if x == "resolve" {
					return true
				}
			}
		}
	}
	return false
}

func (d *Daemon) upstreams(p *Prepared) dnsproxy.RouteUpstreams {
	ups := dnsproxy.RouteUpstreams{}
	if p.DirectSystem {
		ups["direct"] = []dnsproxy.Upstream{dnsproxy.NewSystemUpstream(p.Plan.RouteByName("direct").Mark)}
	}
	for name, t := range p.Config.Tunnels {
		if t.IsTor() {
			route := "tunnel:" + name
			ups[route] = []dnsproxy.Upstream{dnsproxy.NewAddrUpstream("tor", func() string {
				d.mu.Lock()
				defer d.mu.Unlock()
				if ts, ok := d.tunnels[name].(tunnel.TorStatus); ok {
					return ts.DNSAddr()
				}
				return ""
			})}
			continue
		}
		if t.IsOpenVPN() && t.DNS == "" {
			route := "tunnel:" + name
			ups[route] = []dnsproxy.Upstream{dnsproxy.NewPushedUpstream(p.Plan.RouteByName(route).Mark, func() []netip.Addr {
				v, _ := d.pushed.Load(name)
				a, _ := v.([]netip.Addr)
				return a
			})}
		}
	}
	if p.Plan.Captive != nil {
		// the login browser: the network's own resolvers (DHCP), never
		// dns.direct – login pages often only resolve there
		ups[dnsproxy.CaptiveUpstreams] = []dnsproxy.Upstream{dnsproxy.NewSystemUpstream(p.Plan.Captive.Mark)}
	}
	for _, r := range p.Plan.Routes {
		if r.Kind != config.RouteLink {
			continue
		}
		if direct, ok := p.DNSUpstreams["direct"]; ok {
			// an own dns.direct (DoT/DoH) is used on every connection
			for _, s := range direct {
				ups[r.String()] = append(ups[r.String()], dnsproxy.NewUpstream(s, r.Mark))
			}
			continue
		}
		kind := r.Link
		ups[r.String()] = []dnsproxy.Upstream{dnsproxy.NewLinkUpstream(r.Mark, func() []netip.Addr {
			v, _ := d.linkDNS.Load(kind)
			a, _ := v.([]netip.Addr)
			return a
		})}
	}
	for route, specs := range p.DNSUpstreams {
		r := p.Plan.RouteByName(route)
		for _, s := range specs {
			ups[route] = append(ups[route], dnsproxy.NewUpstream(s, r.Mark))
		}
	}
	return ups
}

// checkSecretFile refuses private keys that other users can read.
func checkSecretFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group/others (mode %o), chmod 600 it", path, st.Mode().Perm())
	}
	return nil
}

// Run starts the daemon and blocks until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	if d.Backend == nil {
		d.Backend = DefaultBackend()
	}
	if d.Backend == nil {
		return errors.New("the shunt has no backend for this platform yet")
	}
	self, err := d.Backend.Init()
	if err != nil {
		return err
	}
	d.cg = d.Backend.Groups()
	d.tunnels = map[string]tunnel.Device{}
	d.tunEvents = make(chan struct{}, 1)
	d.restart = make(chan struct{}, 1)
	d.specHash = map[string]string{}
	d.tunErrors = map[string]string{}
	d.netInfo = netdetect.Current()
	d.setLinks(links.Current())
	go d.probeCaptive()
	d.filter = &blocklist.Manager{Dir: d.filterDir(), Log: d.Log, Client: d.downloadClient,
		OnChange: func(f *blocklist.Filter) { d.proxy.SetFilter(f) }}

	d.startGuardBegin()
	d.startDefense(ctx)
	if err := d.reload(self); err != nil {
		return err
	}
	d.startDefenseLoops(ctx)
	go d.filter.Run(ctx)
	go d.runClockCheck(ctx)
	go d.applyNetPrivacy()
	go func() {
		if err := dhcphost.WatchNew(ctx, func() { go d.applyNetPrivacy() }, d.netPolicy, d.Log); err != nil {
			d.Log.Debug("dhcp host name: no NetworkManager signals", "err", err)
		}
	}()
	// The plan is in place: lift the boot lockdown if it was set.
	if err := d.Backend.LiftLockdown(); err != nil {
		d.Log.Warn("could not remove lockdown table", "err", err)
	}

	ln, err := d.listen()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           d.routes(),
		ConnContext:       connContext,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	go func() { _ = srv.Serve(ln) }()
	d.Log.Info("shuntd running", "socket", d.cfg.Daemon.Socket)
	settled := time.AfterFunc(startGuardSettle, d.startGuardDone)
	defer settled.Stop()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go d.watcher.Run(stopWatch)
	go func() {
		if err := d.Backend.WatchHeld(ctx, d.fw.Seen); err != nil {
			d.Log.Warn("app firewall: cannot read the log of waiting programs (they stay blocked without a question)", "err", err)
		}
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				d.fw.Tick(now)
			}
		}
	}()

	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	ruleTick := time.NewTicker(time.Second)
	defer ruleTick.Stop()
	netTick := time.NewTicker(5 * time.Second)
	defer netTick.Stop()
	hup := make(chan os.Signal, 1)
	notifyHUP(hup)
	for {
		select {
		case <-ctx.Done():
			_ = srv.Close()
			d.shutdown()
			d.startGuardDone() // an orderly stop is no failed start
			return nil
		case <-d.restart:
			time.Sleep(200 * time.Millisecond) // let the API answer go out
			_ = srv.Close()
			d.shutdown()
			d.startGuardDone()
			return ErrRestart
		case <-hup:
			if err := d.reload(self); err != nil {
				d.Log.Error("reload failed, keeping previous state", "err", err)
			}
			go d.applyNetPrivacy()
		case <-ruleTick.C:
			d.checkRules()
		case <-tick.C:
			d.watchdog()
			go d.checkHealth()
		case <-d.tunEvents:
			d.tunnelChanged()
		case <-netTick.C:
			d.endPassIfDue(self)
			d.refreshEmergency(self)
			d.checkNetwork()
			d.checkTunnelSources()
			d.mu.Lock()
			if (d.routeSoft != "" || d.plan.Gateway != nil) && d.prep != nil {
				if err := d.syncRoutes(d.plan, d.ifaceUp(d.prep)); err != nil {
					d.Log.Warn("routing sync", "err", err)
				}
			}
			d.mu.Unlock()
			d.mu.Lock()
			again := d.captive != captive.Online && time.Since(d.captiveAt) > 15*time.Second
			d.mu.Unlock()
			if again { // waiting for the user to log in
				go d.probeCaptive()
			}
		}
	}
}

// checkRules notices when something else removed our firewall rules (another
// VPN, "nft flush ruleset", a firewall tool) and puts them back: without
// them the kill switch and every route are gone and traffic leaves directly.
func (d *Daemon) checkRules() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.prep == nil || d.plan == nil || d.rulesIntact() {
		return
	}
	d.Log.Warn("our firewall rules were removed by something else; putting them back")
	var held map[string]engine.Group
	if d.fw != nil {
		held = d.fw.HeldFor(d.plan.CgroupRoot)
	}
	if err := d.Backend.Apply(d.prep.Ruleset, held); err != nil {
		d.Log.Error("could not restore the firewall rules", "err", err)
		return
	}
	d.rulesRestored++
	if err := d.syncRoutes(d.plan, d.ifaceUp(d.prep)); err != nil {
		d.Log.Warn("routing sync", "err", err)
	}
}

// rulesIntact: table inet shunt is there and, while tor-all is strict, the
// emergency table too (a flush that removes only that one would otherwise
// leave tor-all open).
func (d *Daemon) rulesIntact() bool {
	if !d.Backend.Intact() {
		return false
	}
	if em, ok := d.Backend.(Emergencer); ok && d.prep.EmergOn {
		return em.EmergencyIntact()
	}
	return true
}

// clockLimit: a system clock more off than this compared with the time seen
// through the tunnel gets a warning.
const clockLimit = 90 * time.Second

// runClockCheck compares the system clock with web servers asked over the
// default route, when that is a tunnel (the idea of Tails/Whonix; never in
// the clear on a foreign network). It only warns, it sets nothing.
func (d *Daemon) runClockCheck(ctx context.Context) {
	wait := 25 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 20 * time.Minute
		d.mu.Lock()
		viaTunnel := d.plan != nil && d.plan.DefaultRoute.Kind == config.RouteTunnel
		d.mu.Unlock()
		if !viaTunnel {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		off, err := clockcheck.Median(cctx, d.downloadClient(), clockcheck.Sites)
		cancel()
		if err != nil {
			wait = 2 * time.Minute // tunnel not up yet, try again soon
			continue
		}
		d.mu.Lock()
		was := d.clockSet && clockcheck.Skewed(d.clockOff, clockLimit)
		d.clockOff, d.clockSet = off, true
		d.mu.Unlock()
		if clockcheck.Skewed(off, clockLimit) {
			d.Log.Warn("the system clock differs from the time seen through the tunnel", "offset", off.Round(time.Second))
		} else if was {
			d.Log.Info("the system clock agrees with the time seen through the tunnel again")
		}
	}
}

// applyTCPTimestamps follows daemon.tcp_timestamps: "off" switches TCP
// timestamps off (remembering the system value), anything else gives the
// remembered value back. Caller holds d.mu.
func (d *Daemon) applyTCPTimestamps(want string) {
	switch {
	case want == "off" && d.tsOrig == "":
		d.tsOrig = tcpTimestamps()
		if d.tsOrig == "" || d.tsOrig == "0" {
			d.tsOrig = ""
			return
		}
		if err := setTCPTimestamps("0"); err != nil {
			d.Log.Warn("tcp_timestamps: cannot switch off", "err", err)
			d.tsOrig = ""
		}
	case want != "off" && d.tsOrig != "":
		if err := setTCPTimestamps(d.tsOrig); err != nil {
			d.Log.Warn("tcp_timestamps: cannot restore", "err", err)
		}
		d.tsOrig = ""
	}
}

// reload applies config changes. Ordering matters for fail-closed behaviour:
// classification (nft) and kill switch tables go in before any tunnel moves.
func (d *Daemon) reload(selfCgroup string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	root := selfCgroup
	if d.plan != nil {
		root = d.plan.CgroupRoot
	}
	p, err := PrepareOn(d.ConfigPath, root, Env{Net: &d.netInfo, Links: d.links, Backend: d.Backend, Pass: d.ov.Passing(time.Now()), TorAll: d.loadTorAll(), Sleep: d.sleepSet()})
	if err != nil {
		return err
	}
	if d.plan == nil {
		// First start: move ourselves into a leaf so our own traffic (endpoint
		// lookups) is never classified and the subtree root stays empty.
		if err := d.cg.Ensure(p.Plan.DaemonGroup.Path); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
		if err := d.cg.Move(p.Plan.DaemonGroup.Path, os.Getpid()); err != nil {
			return fmt.Errorf("cgroup: move self: %w", err)
		}
	}
	for _, g := range p.Plan.Groups {
		if err := d.cg.Ensure(g.Path); err != nil {
			return fmt.Errorf("cgroup %s: %w", g.Name, err)
		}
	}
	var held map[string]engine.Group
	if d.fw != nil {
		held = d.fw.HeldFor(p.Plan.CgroupRoot)
	}
	if err := d.Backend.Apply(p.Ruleset, held); err != nil {
		return err
	}
	d.emergKey, d.emergAt = p.EmergKey, time.Now()
	if p.EmergOn && !d.emergOn {
		// switched to tor-all: flows begun before it must not carry on
		// outside Tor (stale NAT state, SYN retransmits)
		if f, ok := d.Backend.(EmergencyForgetter); ok {
			n, err := f.ForgetStray(p.EmergDst)
			d.Log.Info("tor-all: earlier connections forgotten", "count", n, "err", err)
		}
	}
	d.emergOn = p.EmergOn
	if d.proxy == nil {
		d.proxy = dnsproxy.New(d.Log, d.Backend.DomainSets())
		d.proxy.Owner = func(proto string, from netip.AddrPort) string {
			o, _ := d.sockets.Of(proto, from)
			return o.Name
		}
		if d.def.m != nil {
			d.proxy.Observer = d.def.m
		}
	}
	ups := d.upstreams(p)
	if err := d.proxy.Update(p.Plan, ups); err != nil {
		return err
	}
	d.warnResolvedBypass(p.DirectSystem)
	d.dnsUps = ups
	if d.socks == nil {
		d.socks = &socks.Manager{Log: d.Log}
	}
	socksTaken := d.socks.Update(d.socksExits(p, ups))
	taken := d.torProxy.Update(p, d.torDial)
	if g, ok := d.Backend.(loopbackGuard); ok {
		lg := LoopbackGuard{TorPorts: taken, Socks: socksTaken, Plan: p.Plan, Exits: d.exitUsers(p.Config, d.socks.States())}
		err := g.GuardLoopback(lg)
		if err != nil && len(lg.Exits) > 0 {
			// the exits must not run unguarded (M-06): stop them, keep
			// blocking what is taken
			d.Log.Error("SOCKS EXITS STOPPED: their guard could not be set", "err", err)
			d.socks.Fail()
			lg.Exits = nil
			err = g.GuardLoopback(lg)
		}
		if err != nil {
			return fmt.Errorf("tor proxy ports %v / socks exits %v are taken by another program and could not be blocked: %w", taken, socksTaken, err)
		}
	}
	if len(taken) > 0 {
		d.Log.Error("TOR PROXY PORT TAKEN BY ANOTHER PROGRAM: traffic of these Tor routes is blocked", "ports", taken)
	}
	if len(socksTaken) > 0 {
		d.Log.Error("SOCKS EXIT ADDRESS TAKEN BY ANOTHER PROGRAM: traffic to it is blocked", "addrs", socksTaken)
	}
	if d.filter != nil {
		var used []string
		if p.Plan.DNS {
			used = p.Config.UsedFilterLevels()
		}
		d.filter.Configure(p.Config.Filter(), used)
	}
	for _, n := range p.Notes {
		d.Log.Warn(n.Text())
	}
	d.cfg, d.plan, d.prep = p.Config, p.Plan, p
	d.defenseApply(p.Config)
	d.defenseNet(d.netInfo)
	d.applyTCPTimestamps(p.Config.Daemon.TCPTimestamps)
	wasPassing := d.passing
	d.passing = d.ov.Passing(time.Now())
	if wasPassing && !d.passing {
		// TCP keeps its route (sticky): flows opened direct during the pass
		// are classified again by their app, so nothing stays unprotected
		if dr := p.Plan.RouteByName("direct"); dr != nil {
			n, err := d.Backend.ForgetTCP(dr.Mark)
			d.Log.Info("pass ended: direct TCP connections re-classified", "count", n, "err", err)
		}
	}
	if d.ignore == nil {
		l, err := check.OpenIgnore(d.statePath("ignored.json"))
		if err != nil {
			d.Log.Warn("hidden warnings: list unreadable, starting empty", "err", err)
		}
		d.ignore = l
	}
	if d.fw == nil {
		d.fw = &firewall.Manager{Log: d.Log, CG: d.cg, Hold: d.Backend.Hold, Store: filepath.Join(filepath.Dir(d.ConfigPath), "apps.json")}
	}
	if err := d.fw.Configure(firewallSettings(p)); err != nil {
		d.Log.Warn("app firewall", "err", err)
	}
	if d.watcher == nil {
		d.watcher = d.Backend.Watcher(d.Log, d.fw.Unknown)
		d.fw.Placed = d.watcher.Place
	}
	d.watcher.SetRecheck(path.Join(p.Plan.CgroupRoot, "apps", "ask"))
	fwMode := p.Config.FirewallMode(p.Network)
	d.watcher.SetFast(fwMode == config.FirewallAsk || fwMode == config.FirewallBlock)
	var targets []appwatch.Target
	for _, r := range p.Plan.AppRules() {
		targets = append(targets, appwatch.Target{Name: r.Name, Sels: r.Apps, Args: r.Args, Path: r.Groups[0].Path})
	}
	d.watcher.SetTargets(targets, p.Plan.CgroupRoot)
	guard := p.Plan.StartGuard(p.Config.Daemon.ConfigCheck == config.CheckStrict)
	d.startErr = d.Backend.StartGuard(p.Plan.CgroupRoot, guard)
	if err := d.startErr; err != nil {
		if !d.startWarned {
			d.startWarned = true
			// loud: without it a starting program can leak its first packets
			if f, ok := startGuardFinding(err, len(p.Plan.AppRules()) > 0, fwMode); ok {
				d.Log.Error("START GUARD NOT AVAILABLE: "+f.Text(), "err", err)
			} else {
				d.Log.Warn("eBPF start guard not available: the first packets of a starting app may take the default route", "err", err)
			}
		}
	} else if !d.startLogged && d.Backend.StartGuardStats() != nil {
		d.startLogged = true
		st := d.Backend.StartGuardStats()
		d.Log.Info("eBPF start guard loaded", "programs", len(guard),
			"raw_tracepoints", st["raw_tracepoints"] == 1, "children_followed", st["no_child_inherit"] == 0)
	}
	// After a restart the processes are still in their groups but the new
	// watcher does not know them: adopt them, so sticky routes keep working.
	for _, g := range append(p.Plan.Groups, engine.Group{Path: path.Join(p.Plan.CgroupRoot, "apps", "free")}) {
		procs, _ := d.cg.Procs(g.Path)
		for _, pid := range procs {
			d.watcher.Place(pid, g.Path)
		}
	}
	return d.syncTunnels()
}

// syncTunnels brings tunnels in line with the prepared config. Tunnels that
// changed or vanished go down first; their tables keep the unreachable route,
// so their traffic is blocked meanwhile. Caller holds d.mu.
func (d *Daemon) syncTunnels() error {
	p := d.prep
	for name, t := range d.tunnels {
		if p.Config.Tunnels[name].Disabled {
			d.Log.Info("tunnel switched off", "tunnel", name)
			t.Down()
			delete(d.tunnels, name)
			delete(d.specHash, name)
			continue
		}
		if p.Hashes[name] != d.specHash[name] || !t.Alive() {
			if !t.Alive() {
				d.Log.Warn("tunnel interface vanished, restarting", "tunnel", name)
			}
			t.Down()
			delete(d.tunnels, name)
			delete(d.specHash, name)
		}
	}
	if err := d.syncRoutes(p.Plan, d.ifaceUp(p)); err != nil {
		return err
	}
	d.tunErrors = map[string]string{}
	d.tsSetup = nil
	for name, tc := range p.Config.Tunnels {
		if _, ok := d.tunnels[name]; ok || tc.Disabled {
			continue
		}
		// A second hop's encrypted packets take the first hop's route.
		mark := engine.MarkBypass
		if tc.Via != "" {
			mark = p.Plan.RouteByName(tc.Via).Mark
		}
		var t tunnel.Device
		var err error
		if tc.IsTor() {
			tr := p.Plan.RouteByName("tunnel:" + name)
			dir := torCgroupDir(tr.TorGroup)
			if tr.TorGroup != "" && dir == "" {
				// never start tor outside the group that routes it
				err = errors.New("cannot place tor in its cgroup (needed for via)")
			} else {
				t, err = tunnel.StartTor(tunnel.TorSpec{Name: name, DataDir: filepath.Join(torDataRoot, name),
					RunDir: filepath.Dir(p.Config.Daemon.Socket), Bridges: tc.Bridges, Isolate: tc.Isolate, CgroupDir: dir}, d.Log, d.signalTunnel)
			}
		} else if tc.IsTailscale() {
			t, err = tunnel.StartTailscale(tunnel.TailscaleSpec{Name: name, Iface: tc.Interface, Conf: p.TS[name],
				RunDir: filepath.Dir(p.Config.Daemon.Socket), StateDir: filepath.Join("/var/lib/shunt", "ts-"+name)}, d.Log, d.signalTunnel)
		} else if tc.IsOpenVPN() {
			d.pushed.Delete(name)
			t, err = tunnel.StartOpenVPN(tunnel.OpenVPNSpec{Name: name, Iface: tc.Interface, Config: d.absConf(tc.Config),
				AuthFile: p.AuthFiles[name], Mark: mark, PIDDir: filepath.Dir(p.Config.Daemon.Socket)}, d.Log, d.signalTunnel)
		} else {
			t, err = tunnel.Up(tunnel.Spec{Name: name, Iface: tc.Interface, Driver: tc.Driver, Conf: hopConf(p, name), Mark: mark, Disguise: tc.Disguise}, d.Log)
		}
		if err != nil {
			d.Log.Error("tunnel up failed, its traffic stays blocked", "tunnel", name, "err", err)
			d.tunErrors[name] = err.Error()
			if tc.IsTailscale() && tailscaleNeedsSetup(err) {
				d.tsSetup = append(d.tsSetup, name)
				d.tunErrors[name] += " (run: sudo shuntd setup-tailscale)"
			}
			continue
		}
		d.tunnels[name] = t
		d.specHash[name] = p.Hashes[name]
		d.Log.Info("tunnel up", "tunnel", name, "iface", tc.Interface, "driver", t.DriverName(), "via", tc.Via)
	}
	return d.syncRoutes(p.Plan, d.ifaceUp(p))
}

// firewallSettings derives the app firewall settings from a prepared config.
func firewallSettings(p *Prepared) firewall.Settings {
	groups := map[string]string{}
	for _, r := range p.Plan.Routes {
		if g, ok := p.Plan.Group(engine.ViaGroupName(r.String())); ok {
			groups[r.String()] = g.Path
		}
	}
	s := firewall.Settings{Mode: p.Config.FirewallMode(p.Network), Timeout: time.Duration(p.Config.FirewallTimeout()) * time.Second,
		Root: p.Plan.CgroupRoot, Groups: groups}
	if p.Config.Firewall != nil {
		s.AskTerminal = p.Config.Firewall.AskTerminal
	}
	return s
}

// applyNetPrivacy sets the NetworkManager profiles for daemon.dhcp_hostname
// and daemon.mac; the network we are on decides for the profile in use.
func (d *Daemon) applyNetPrivacy() {
	if pol, ok := d.netPolicy(); ok {
		dhcphost.Apply(context.Background(), pol, d.Log)
	}
}

// netPolicy is the policy for the NetworkManager profiles (false = no
// config yet).
func (d *Daemon) netPolicy() (dhcphost.Policy, bool) {
	d.mu.Lock()
	c, info := d.cfg, d.netInfo
	d.mu.Unlock()
	if c == nil {
		return dhcphost.Policy{}, false
	}
	pol := dhcphost.Policy{Config: c}
	if n := c.MatchNetwork(info.SSID, info.GatewayMAC); n != nil {
		pol.Current = n.Name
	}
	return pol, true
}

// checkNetwork follows network changes (Wi-Fi roaming, cable plugged in)
// and switches the default route when a [[network]] profile starts or stops
// matching.
func (d *Daemon) checkNetwork() {
	info, ls := netdetect.Current(), links.Current()
	d.mu.Lock()
	// another Wi-Fi/cable interface in use: the ruleset names it
	relink := ls.Names() != d.links.Names()
	if ls.Key() != d.links.Key() {
		d.setLinks(ls)
		if !relink && d.prep != nil { // same interfaces, new gateway
			if err := d.syncRoutes(d.plan, d.ifaceUp(d.prep)); err != nil {
				d.Log.Warn("routing sync after link change", "err", err)
			}
		}
	}
	moved := info.Key() != d.netInfo.Key() || info.Exposure() != d.netInfo.Exposure()
	if relink {
		d.Log.Info("connections changed", "links", ls.Names())
		d.netRetry = true // reload below
	}
	if !moved && !d.netRetry {
		d.mu.Unlock()
		return
	}
	d.netInfo = info
	if moved {
		go d.probeCaptive()
		d.defenseNet(info)
		go d.applyNetPrivacy() // the profile in use may want another setting here
		if d.prep != nil {     // allow_lan routes follow the attached networks
			if err := d.syncRoutes(d.plan, d.ifaceUp(d.prep)); err != nil {
				d.Log.Warn("routing sync after network change", "err", err)
			}
		}
	}
	want := ""
	if n := d.cfg.MatchNetwork(info.SSID, info.GatewayMAC); n != nil {
		want = n.Name
	}
	have, root := d.prep.Network, d.plan.CgroupRoot
	retry := d.netRetry
	d.netRetry = false
	d.mu.Unlock()
	if want == have && !retry {
		return
	}
	d.Log.Info("network changed", "ssid", info.SSID, "gateway_mac", info.GatewayMAC, "profile", want, "previous", have)
	if err := d.reload(root); err != nil {
		// the old profile's default route stays in force: try again on
		// the next tick instead of waiting for the next network change
		d.Log.Error("reload for network change failed, retrying", "err", err)
		d.mu.Lock()
		d.netRetry = true
		d.mu.Unlock()
	}
}

// checkTunnelSources lets tunnels that depend on the machine's source
// address (OpenVPN over TCP) react to a network change; see
// tunnel.NetChecker. Runs outside d.mu: it reads /proc and netlink.
func (d *Daemon) checkTunnelSources() {
	d.mu.Lock()
	var cs []tunnel.NetChecker
	for _, t := range d.tunnels {
		if c, ok := t.(tunnel.NetChecker); ok {
			cs = append(cs, c)
		}
	}
	d.mu.Unlock()
	for _, c := range cs {
		c.CheckNetwork()
	}
}

// syncRoutes brings the routing tables in line with plan. Routes that could
// not be copied yet (a link coming up: its table blocks meanwhile) are
// logged and retried on the next network tick instead of failing a reload.
// Caller holds d.mu.
func (d *Daemon) syncRoutes(plan *engine.Plan, up map[string]bool) error {
	hard, soft := routing.Split(d.Backend.SyncRoutes(plan, up))
	msg := ""
	for _, e := range soft {
		msg += e.Error() + "; "
	}
	if msg != "" && msg != d.routeSoft {
		d.Log.Warn("routes not in place yet, retrying", "errors", msg)
	}
	d.routeSoft = msg
	return hard
}

// setLinks stores the connected links and their DNS servers. Caller holds
// d.mu (or runs before anything else).
func (d *Daemon) setLinks(ls links.State) {
	d.links = ls
	for _, k := range config.LinkKinds {
		d.linkDNS.Store(k, ls[k].DNS)
	}
}

// usedLinks lists the link kinds that rules, the default route or tunnels
// (via) use.
func usedLinks(c *config.Config, p *engine.Plan) []string {
	used := map[string]bool{}
	mark := func(s string) {
		if k, ok := strings.CutPrefix(s, "link:"); ok {
			used[k] = true
		}
	}
	mark(p.DefaultRoute.String())
	for _, r := range p.Rules {
		if !strings.HasPrefix(r.Name, "via:") && r.Route != nil { // not the implicit run-in-route rules
			mark(r.Route.String())
		}
	}
	for _, t := range c.Tunnels {
		mark(t.Via)
	}
	var out []string
	for _, k := range config.LinkKinds {
		if used[k] {
			out = append(out, k)
		}
	}
	return out
}

func linkLabel(kind string) string {
	switch kind {
	case "wifi":
		return "Wi-Fi"
	case "ethernet":
		return "cable (Ethernet)"
	}
	return "mobile (LTE/5G)"
}

// HopOverhead is what one WireGuard encapsulation adds (IPv6 outer header
// worst case): a hop inside another tunnel needs that much less MTU.
const HopOverhead = 80

// hopConf returns the WireGuard config to use for a tunnel; a second hop
// without its own MTU gets the outer tunnel's MTU minus HopOverhead.
func hopConf(p *Prepared, name string) *wgconf.Config {
	wc := p.Confs[name]
	tc := p.Config.Tunnels[name]
	if tc.Via == "" || wc.MTU != 0 || strings.HasPrefix(tc.Via, "link:") {
		return wc
	}
	outer := strings.TrimPrefix(tc.Via, "tunnel:")
	mtu := tunnel.DefaultMTU
	if p.Config.Tunnels[outer].IsTailscale() {
		mtu = 1280
	} else if p.Config.Tunnels[outer].IsOpenVPN() {
		mtu = 1500
	} else if oc := p.Confs[outer]; oc != nil && oc.MTU != 0 {
		mtu = oc.MTU
	} else if oc != nil && p.Config.Tunnels[outer].Via != "" {
		mtu = hopConf(p, outer).MTU // hop of a hop
	}
	c := *wc
	c.MTU = mtu - HopOverhead
	return &c
}

func quoteSSID(s string) string {
	if s == "" {
		return ""
	}
	return " (" + strconv.Quote(s) + ")"
}

// probeCaptive looks for a Wi-Fi login page (see package captive).
func (d *Daemon) probeCaptive() {
	d.mu.Lock()
	if d.cfg != nil && !d.cfg.Daemon.CaptiveCheckOn() {
		d.captive, d.captiveURL = "", "" // switched off: no stale login page
		d.mu.Unlock()
		return
	}
	if d.probing {
		d.mu.Unlock()
		return
	}
	d.probing = true
	d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	state, login := captive.Probe(ctx, captive.URL())
	cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.probing, d.captiveAt = false, time.Now()
	if state != d.captive {
		switch state {
		case captive.Portal:
			d.Log.Warn("Wi-Fi login page detected: tunnels cannot connect until you log in (shunt captive)", "page", login, "ssid", d.netInfo.SSID)
			d.defenseReport(defense.Event{Kind: defense.KindObservation, Severity: defense.SevInfo, Detail: "captive portal: the network wants a login before it is open"})
		case captive.Online:
			if d.captive == captive.Portal {
				d.Log.Info("Wi-Fi login done, network is open")
			}
		}
	}
	d.captive, d.captiveURL = state, login
}

// signalTunnel is called by OpenVPN tunnels from their own goroutines; it
// must never block (Down waits for those goroutines while holding d.mu).
func (d *Daemon) signalTunnel() {
	select {
	case d.tunEvents <- struct{}{}:
	default:
	}
}

// tunnelChanged picks up an OpenVPN (re)connect: its interface addresses
// decide which families get routes, and its pushed DNS servers.
func (d *Daemon) tunnelChanged() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, t := range d.tunnels {
		if o, ok := t.(tunnel.Pusher); ok {
			d.pushed.Store(name, o.DNS())
		}
	}
	if d.prep != nil {
		if err := d.syncRoutes(d.plan, d.ifaceUp(d.prep)); err != nil {
			d.Log.Error("routing sync failed", "err", err)
		}
	}
}

func (d *Daemon) ifaceUp(p *Prepared) map[string]bool {
	up := map[string]bool{}
	for name := range d.tunnels {
		if tc, ok := p.Config.Tunnels[name]; ok && !tc.IsTor() {
			up[tc.Interface] = true
		}
	}
	return up
}

func (d *Daemon) watchdog() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.watchdogLocked()
}

func (d *Daemon) watchdogLocked() {
	if len(d.tunErrors) > 0 || d.anyDead() {
		if err := d.syncTunnels(); err != nil {
			d.Log.Error("tunnel resync failed", "err", err)
		}
	}
	for name, t := range d.tunnels {
		changed, err := t.Reresolve(time.Now())
		if err != nil {
			d.Log.Warn("endpoint re-resolve failed", "tunnel", name, "err", err)
		}
		for _, c := range changed {
			// A changed endpoint is expected with DDNS, but could also be
			// DNS manipulation: always log it.
			d.Log.Warn("endpoint changed", "tunnel", name, "change", c)
		}
	}
}

func (d *Daemon) anyDead() bool {
	for _, t := range d.tunnels {
		if !t.Alive() {
			return true
		}
	}
	return false
}

// linkAbsent tells whether route is a link route (link:wifi, …) whose
// connection does not exist right now. Called with d.mu held.
func (d *Daemon) linkAbsent(route string) bool {
	if d.plan == nil || !strings.HasPrefix(route, "link:") {
		return false
	}
	for _, r := range d.plan.Routes {
		if r.Kind == config.RouteLink && r.String() == route {
			return r.Iface == ""
		}
	}
	return false
}

// warnResolvedBypass logs once per setting when direct DNS goes to the
// system resolvers while systemd-resolved is set to use DNS-over-TLS or
// DNSSEC: shuntd asks resolved's upstreams itself in plain UDP (the stub on
// loopback would loop back into the proxy), so those protections do not
// apply to direct queries (report L-13).
func (d *Daemon) warnResolvedBypass(directSystem bool) {
	if !directSystem || runtime.GOOS != "linux" {
		d.resolvedWarned = ""
		return
	}
	prot := strings.Join(dnsproxy.ResolvedProtections(), ", ")
	if prot != "" && prot != d.resolvedWarned {
		d.Log.Warn("direct DNS goes to the system resolvers in plain UDP, past systemd-resolved: its settings do not apply to it; set dns.direct to a DoT or DoH upstream to keep them", "resolved", prot)
	}
	d.resolvedWarned = prot
}

// shutdown removes tunnels but leaves nft rules and kill switch tables in
// place: traffic of tunnelled apps stays blocked until shuntd is back or
// `shuntd cleanup` is run explicitly.
func (d *Daemon) shutdown() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applyTCPTimestamps("keep")
	for _, t := range d.tunnels {
		t.Down()
	}
	d.tunnels = map[string]tunnel.Device{}
	if d.book != nil {
		_ = d.book.Close()
	}
	if wc, ok := d.Backend.(WayCounter); ok {
		_ = wc.WaysOff()
		d.waysKey = ""
	}
	if d.plan != nil {
		_ = d.Backend.SyncRoutes(d.plan, nil) // shutting down: soft or not
	}
	if d.plan != nil {
		// tunnels' DNS keeps going to the closed proxy (fails closed), direct
		// DNS reaches the system resolver again
		if err := d.Backend.Stopped(d.plan); err != nil {
			d.Log.Warn("direct DNS stays blocked while shuntd is down", "err", err)
		}
	}
	if d.proxy != nil {
		d.proxy.Close()
	}
	if d.socks != nil {
		d.socks.Close()
	}
	d.torProxy.Close()
	if g, ok := d.Backend.(loopbackGuard); ok && d.plan != nil {
		if err := g.GuardLoopback(stoppedGuard(d.cfg, d.plan)); err != nil {
			d.Log.Warn("loopback ports of shuntd stay open to other programs while it is down", "err", err)
		}
	}
	_ = os.Remove(d.cfg.Daemon.Socket)
	d.Log.Info("shuntd stopped; kill switch stays active for tunnels, direct goes on")
}

func (d *Daemon) listen() (net.Listener, error) {
	sock := d.cfg.Daemon.Socket
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(sock)
	ln, err := listenPrivate(sock)
	if err != nil {
		return nil, err
	}
	if g := d.cfg.Daemon.SocketGroup; g != "" {
		grp, err := user.LookupGroup(g)
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("socket_group: %w", err)
		}
		gid, _ := strconv.Atoi(grp.Gid)
		if err := os.Chown(sock, 0, gid); err != nil {
			ln.Close()
			return nil, err
		}
		if err := os.Chmod(sock, 0o660); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

func (d *Daemon) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.status())
	})
	d.defenseRoutes(mux)
	d.ignoreRoutes(mux)
	mux.HandleFunc("GET /v1/history", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		book := d.book
		d.mu.Unlock()
		if book == nil {
			book, _ = stats.Open("")
		}
		writeJSON(w, http.StatusOK, book.History(r.URL.Query().Get("range"), time.Now()))
	})
	mux.HandleFunc("POST /v1/run", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r.Context())
		if p == nil || !p.alive() {
			writeErr(w, http.StatusForbidden, errors.New("no peer credentials"))
			return
		}
		var req api.RunRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		d.mu.Lock()
		g, ok := d.plan.Group(req.Group)
		from, to := d.leaveRoute(int(p.pid)), d.groupRoute(g)
		hop := d.tunnelHopFromDefault(int(p.pid), from, to)
		// a Wi-Fi login page: the tunnels can't connect anyway, and the
		// login browser (shunt captive) has to go direct
		portal := portalException(d.captive, req.Group, to)
		d.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, fmt.Errorf("unknown group %q", req.Group))
			return
		}
		// A process that already runs in a route may only move to the same
		// route or to block; anything else is an escape and needs manage.
		// Exception: from the default route (not placed anywhere) into
		// another non-Tor tunnel – menu entries "through tunnel X" would
		// otherwise ask for the admin password on every start.
		if from != "" && from != to && to != "block" && !portal && !hop {
			if err := d.authorize(r.Context(), p); err != nil {
				writeErr(w, http.StatusForbidden, fmt.Errorf("leaving route %s: %w", from, err))
				return
			}
		}
		// PID reuse: only move the process that asked, verified by start time
		// before and after the move.
		if !p.alive() {
			writeErr(w, http.StatusForbidden, errors.New("caller is gone"))
			return
		}
		if err := d.cg.Move(g.Path, int(p.pid)); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if !p.alive() {
			d.Log.Warn("caller vanished during attach", "pid", p.pid)
			writeErr(w, http.StatusConflict, errors.New("caller is gone"))
			return
		}
		d.watcher.Place(int(p.pid), g.Path) // desktops/browsers move it into scopes: keep it here
		d.Log.Info("process attached", "pid", p.pid, "uid", p.uid, "group", g.Name)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/adopt", func(w http.ResponseWriter, r *http.Request) {
		p := peerOf(r.Context())
		if p == nil || !p.alive() {
			writeErr(w, http.StatusForbidden, errors.New("no peer credentials"))
			return
		}
		var req api.AdoptRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if len(req.PIDs) == 0 || len(req.PIDs) > 64 {
			writeErr(w, http.StatusBadRequest, errors.New("1 to 64 pids"))
			return
		}
		d.mu.Lock()
		g, ok := d.plan.Group(req.Group)
		d.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, fmt.Errorf("unknown group %q", req.Group))
			return
		}
		moved := 0
		for _, pid := range req.PIDs {
			if err := d.adoptable(p, pid); err != nil {
				d.Log.Debug("adopt refused", "pid", pid, "why", err)
				continue
			}
			if err := d.cg.Move(g.Path, pid); err != nil {
				continue // gone already
			}
			d.watcher.Place(pid, g.Path)
			moved++
			d.Log.Info("process adopted", "pid", pid, "uid", p.uid, "group", g.Name)
		}
		writeJSON(w, http.StatusOK, map[string]int{"moved": moved})
	})
	mux.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		var req api.ProbeRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		d.mu.Lock()
		g, ok := d.plan.Group(engine.ViaGroupName(req.Route))
		torRoute := false
		if rt := d.plan.RouteByName(req.Route); rt != nil {
			torRoute = rt.Tor
		}
		d.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, fmt.Errorf("unknown route %q", req.Route))
			return
		}
		out, err := d.runProbe(r.Context(), g.Path, torRoute)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
	mux.HandleFunc("POST /v1/speedtest/step", func(w http.ResponseWriter, r *http.Request) {
		var req api.SpeedStepRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := req.Step.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if req.Route == "block" {
			writeErr(w, http.StatusBadRequest, errors.New("the block route has no internet to measure"))
			return
		}
		d.mu.Lock()
		g, ok := d.plan.Group(engine.ViaGroupName(req.Route))
		d.mu.Unlock()
		if !ok {
			writeErr(w, http.StatusNotFound, fmt.Errorf("unknown route %q", req.Route))
			return
		}
		// one at a time: two measurements would disturb each other
		select {
		case speedSlot <- struct{}{}:
			defer func() { <-speedSlot }()
		case <-r.Context().Done():
			return
		}
		out, err := d.runIn(r.Context(), g.Path, 60*time.Second, "speedtest-step", req.Step.Provider, req.Step.Kind, strconv.FormatInt(req.Step.Bytes, 10))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
	mux.HandleFunc("POST /v1/reload", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		d.mu.Lock()
		root := d.plan.CgroupRoot
		d.mu.Unlock()
		if err := d.reload(root); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/dnsfilter/refresh", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		d.filter.Refresh()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		v, err := d.configView()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	rawOf := func(req api.ConfigSave) ([]byte, error) {
		if req.Config != nil {
			// Only these daemon settings are locked to the file; the rest of
			// [daemon] (default_route) is editable.
			d.mu.Lock()
			cur := d.cfg.Daemon
			d.mu.Unlock()
			req.Config.Daemon.Socket = cur.Socket
			req.Config.Daemon.SocketGroup = cur.SocketGroup
			req.Config.Daemon.CgroupRoot = cur.CgroupRoot
			req.Config.Daemon.APIAuth = cur.APIAuth
			return req.Config.Encode()
		}
		if req.Raw == "" {
			return nil, errors.New("empty config")
		}
		return []byte(req.Raw), nil
	}
	mux.HandleFunc("POST /v1/config/check", func(w http.ResponseWriter, r *http.Request) {
		var req api.ConfigSave
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		raw, err := rawOf(req)
		var p *Prepared
		if err == nil {
			p, err = d.checkCandidate(raw)
		}
		if err != nil {
			writeJSON(w, http.StatusOK, api.CheckResult{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, api.CheckResult{OK: true, Warnings: check.Texts(p.Notes), Notices: p.Notes})
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.ConfigSave
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		raw, err := rawOf(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := d.saveConfig(raw, req.Version)
		if errors.Is(err, errConflict) {
			writeErr(w, http.StatusConflict, err)
			return
		}
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		writeJSON(w, http.StatusOK, api.CheckResult{OK: true, Warnings: check.Texts(p.Notes), Notices: p.Notes})
	})
	mux.HandleFunc("POST /v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.TunnelImport
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := d.importTunnel(req)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		writeJSON(w, http.StatusOK, api.CheckResult{OK: true, Warnings: check.Texts(p.Notes), Notices: p.Notes})
	})
	mux.HandleFunc("DELETE /v1/tunnels/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		if err := d.deleteTunnel(r.PathValue("name")); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// New circuits for a Tor tunnel (SIGNAL NEWNYM). Any member of the group
	// may ask: it only makes tor build fresh circuits for new connections.
	mux.HandleFunc("GET /v1/mullvad", func(w http.ResponseWriter, r *http.Request) {
		st, err := d.MullvadStatus()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("GET /v1/mullvad/relays", func(w http.ResponseWriter, r *http.Request) {
		cs, err := d.MullvadRelays()
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, cs)
	})
	mux.HandleFunc("POST /v1/mullvad/login", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.MullvadLogin
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.MullvadLogin(req.Name, req.Account); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/mullvad/connect", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.MullvadConnect
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.MullvadConnect(req); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/mullvad/chain", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.MullvadChain
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.MullvadChain(req); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/mullvad/chain/delete", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.MullvadChainDelete
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.MullvadChainDelete(req.Name); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/mullvad/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.MullvadLogout
		if r.ContentLength != 0 {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
		}
		if err := d.MullvadLogout(req.Name); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/tunnels/{name}/newnym", func(w http.ResponseWriter, r *http.Request) {
		if err := d.newIdentity(r.PathValue("name")); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/tunnels/{name}/state", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.TunnelState
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.setTunnelState(r.PathValue("name"), req.State, time.Duration(req.Seconds)*time.Second); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/tunnels/{name}/rename", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		var req api.TunnelRename
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := d.renameTunnel(r.PathValue("name"), req.To); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/pending", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.fw.List())
	})
	mux.HandleFunc("POST /v1/pending/{id}", func(w http.ResponseWriter, r *http.Request) {
		var req api.FirewallDecision
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		// A program that is itself held or routed must not let itself out:
		// deciding is for the desktop user (or root/polkit).
		if p := peerOf(r.Context()); p == nil || d.inShuntGroup(int(p.pid)) {
			if err := d.authorize(r.Context(), p); err != nil {
				writeErr(w, http.StatusForbidden, fmt.Errorf("deciding from inside a route: %w", err))
				return
			}
		}
		if err := d.fw.Decide(r.PathValue("id"), req.Route, req.Remember); err != nil {
			code := http.StatusUnprocessableEntity
			if errors.Is(err, firewall.ErrUnknown) {
				code = http.StatusNotFound
			}
			writeErr(w, code, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/firewall/apps", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.fw.Remembered())
	})
	mux.HandleFunc("DELETE /v1/firewall/apps", func(w http.ResponseWriter, r *http.Request) {
		// same as deciding: a blocked program must not forget its own block
		if p := peerOf(r.Context()); p == nil || d.inShuntGroup(int(p.pid)) {
			if err := d.authorize(r.Context(), p); err != nil {
				writeErr(w, http.StatusForbidden, fmt.Errorf("forgetting from inside a route: %w", err))
				return
			}
		}
		if err := d.fw.Forget(r.URL.Query().Get("key")); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/inbound/network", func(w http.ResponseWriter, r *http.Request) {
		var req api.InboundDecision
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		// trusting a network opens ports: managing; keeping it closed is not
		if req.Action != "closed" {
			if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
				writeErr(w, http.StatusForbidden, err)
				return
			}
		}
		if err := d.decideInbound(req); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// TODO(paket B): /v1/defense (GET status), /v1/defense/events?since=N (GET),
	// /v1/defense/config (POST defense.Config), /v1/defense/unban (POST
	// api.DefenseUnban) and api.Status.Defense. The UI (paket C) and the mock
	// daemon (test/mockd) already speak them; types: internal/defense/types.go.
	mux.HandleFunc("GET /v1/listening", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.listening())
	})
	mux.HandleFunc("GET /v1/procs", func(w http.ResponseWriter, r *http.Request) {
		name := strings.ToLower(r.URL.Query().Get("name"))
		if name == "" {
			writeErr(w, http.StatusBadRequest, errors.New("name missing"))
			return
		}
		writeJSON(w, http.StatusOK, d.procs(name))
	})
	mux.HandleFunc("POST /v1/restart", func(w http.ResponseWriter, r *http.Request) {
		if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
			writeErr(w, http.StatusForbidden, err)
			return
		}
		d.Log.Warn("restart requested via API", "uid", peerOf(r.Context()).uid)
		select {
		case d.restart <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("POST /v1/pass", func(w http.ResponseWriter, r *http.Request) {
		var req api.PassRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		// letting everything through loosens protection: password
		if req.Minutes > 0 {
			if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
				writeErr(w, http.StatusForbidden, err)
				return
			}
		}
		until := d.ov.Pass(time.Duration(req.Minutes)*time.Minute, time.Now())
		if err := d.reload(d.selfCgroup()); err != nil {
			d.ov.Pass(0, time.Now())
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		d.Log.Warn("pass", "minutes", req.Minutes, "until", until)
		w.WriteHeader(http.StatusNoContent)
	})
	// Emergency switch: everything through a Tor tunnel. Turning it on never
	// waits for a password (like panic); turning it off does.
	mux.HandleFunc("POST /v1/torall", func(w http.ResponseWriter, r *http.Request) {
		var req api.TorAllRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if !req.On {
			if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
				writeErr(w, http.StatusForbidden, err)
				return
			}
		}
		if err := d.setTorAll(req.On, req.Tunnel); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/panic", func(w http.ResponseWriter, r *http.Request) {
		var req api.PanicRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		// panic ON never waits for a password; lifting it does
		if !req.On {
			if err := d.authorize(r.Context(), peerOf(r.Context())); err != nil {
				writeErr(w, http.StatusForbidden, err)
				return
			}
		}
		if err := d.Backend.Panic(req.On); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		d.mu.Lock()
		d.panic = req.On
		killTunnelApps := req.On && d.cfg.Daemon.PanicKill
		plan := d.plan
		d.mu.Unlock()
		d.Log.Warn("panic mode", "on", req.On)
		if killTunnelApps { // the network is closed already
			d.Log.Warn("panic: ended programs in tunnel groups", "count", d.killGroups(plan.TunnelGroups()))
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// probeSlots limits concurrent leak test probes (one per route is normal).
var probeSlots = make(chan struct{}, 16)

// speedSlot: one speed measurement at a time.
var speedSlot = make(chan struct{}, 1)

// runProbe runs `shuntd probe` (fixed targets, nothing the caller chooses)
// inside the cgroup at path, so its traffic takes exactly that route. The
// probe waits for a line on stdin: it is moved before it sends anything.
func (d *Daemon) runProbe(ctx context.Context, path string, tor bool) ([]byte, error) {
	select {
	case probeSlots <- struct{}{}:
		defer func() { <-probeSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if tor { // Tor's DNS port cannot answer the resolver query: ask check.torproject.org instead
		return d.runIn(ctx, path, 30*time.Second, "probe", "tor")
	}
	return d.runIn(ctx, path, 30*time.Second, "probe")
}

// runIn runs `shuntd args...` inside the cgroup at path and returns what it
// prints; it starts only after it was moved (it waits for a line on stdin).
func (d *Daemon) runIn(ctx context.Context, path string, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, selfExe(), args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := d.cg.Move(path, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	_, _ = in.Write([]byte("go\n"))
	in.Close()
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// status is the status as the API serves it: without the warnings the
// user hid (check/ignore.go).
func (d *Daemon) status() api.Status {
	st := d.statusAll()
	d.mu.Lock()
	l := d.ignore
	d.mu.Unlock()
	api.HideWarnings(&st, l)
	return st
}

// statusAll is the status with every warning.
func (d *Daemon) statusAll() api.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	ovs := d.ov.Status(time.Now())
	st := api.Status{DefaultRoute: d.plan.DefaultRoute.String(), Panic: d.panic, PassLeft: ovs.PassLeft, TorAll: d.torAll, DNS: map[string][]string{},
		Network: d.prep.Network, NetInfo: d.netInfo, Captive: d.captive, CaptiveURL: d.captiveURL,
		Firewall: d.cfg.FirewallMode(d.prep.Network), Version: d.Version, PanicKill: d.cfg.Daemon.PanicKill,
		Defense: d.defenseBrief()}
	if d.fw != nil {
		st.Pending = len(d.fw.List())
	}
	if d.plan.Inbound != nil {
		st.Inbound = d.plan.Inbound.Mode
		st.InboundAsk = d.inboundAsk()
	}
	notes := append([]check.Finding(nil), d.prep.Notes...)
	notes = append(notes, d.startGuardNote()...)
	st.Findings = d.prep.Findings
	st.StartGuard = d.Backend.StartGuardStats()
	if f, ok := startGuardFinding(d.startErr, len(d.plan.AppRules()) > 0, d.cfg.FirewallMode(d.prep.Network)); ok {
		notes = append(notes, f)
		st.Findings = append(append([]check.Finding(nil), st.Findings...), f)
	}
	if len(d.tsSetup) > 0 {
		f := check.Note("tailscale-setup", "Tailscale tunnel {names} stays blocked: the service may not create the network namespace it needs. Allow it once with: sudo shuntd setup-tailscale", "names", strings.Join(d.tsSetup, ", "))
		notes = append(notes, f)
		st.Findings = append(append([]check.Finding(nil), st.Findings...), f)
	}
	if d.clockSet && clockcheck.Skewed(d.clockOff, clockLimit) {
		notes = append(notes, check.Note("clock", "The system clock differs by {offset} from the time seen through the tunnel (negative: the clock is ahead): handshakes and certificate checks may fail (fix it with timedatectl set-ntp true).", "offset", d.clockOff.Round(time.Second).String()))
	}
	if d.book != nil {
		st.Traffic = d.book.Summaries(time.Now())
	}
	for route, ups := range d.dnsUps {
		for _, u := range ups {
			st.DNS[route] = append(st.DNS[route], u.String())
			if su, ok := u.(*dnsproxy.SystemUpstream); ok && len(su.Servers()) == 0 {
				notes = append(notes, check.Note("dns.nosystem", "No system DNS resolver found for the direct route (yet): set dns.direct if this persists."))
			}
		}
	}
	if d.captive == captive.Portal {
		notes = append(notes, check.Note("captive", "Wi-Fi login page in the way{ssid}: tunnels can't connect until you log in – shunt captive (or the tray: Wi-Fi login page).", "ssid", quoteSSID(d.netInfo.SSID)))
	}
	if d.proxy != nil {
		if f := d.proxy.Health(); len(f) > 0 {
			st.DNSFailing = f
			routes := make([]string, 0, len(f))
			for r := range f {
				// a switched-off tunnel is blocked on purpose, DNS included
				if t, ok := d.cfg.Tunnels[strings.TrimPrefix(r, "tunnel:")]; ok && strings.HasPrefix(r, "tunnel:") && t.Disabled {
					delete(f, r)
					continue
				}
				// no Wi-Fi / mobile connection (or no such hardware): its
				// route is blocked on purpose, there is no DNS to expect
				if d.linkAbsent(r) {
					delete(f, r)
					continue
				}
				routes = append(routes, r)
			}
			sort.Strings(routes)
			for _, r := range routes {
				if strings.HasPrefix(r, "tunnel:") {
					notes = append(notes, check.Note("dns.fails.tunnel", "DNS for {route} fails ({error}) – is that DNS server reachable through the tunnel? A server in your home network usually is not.", "route", r, "error", f[r]))
				} else {
					notes = append(notes, check.Note("dns.fails", "DNS for {route} fails ({error}).", "route", r, "error", f[r]))
				}
			}
		}
	}
	names := make([]string, 0, len(d.cfg.Tunnels))
	for n := range d.cfg.Tunnels {
		names = append(names, n)
	}
	sort.Strings(names)
	var socksStates map[string]string
	if d.socks != nil {
		socksStates = d.socks.States()
	}
	for _, n := range names {
		ts := api.TunnelStatus{Name: n, Iface: d.cfg.Tunnels[n].Interface, Error: d.tunErrors[n], Via: d.cfg.Tunnels[n].Via, Socks: d.cfg.Tunnels[n].Socks, SocksState: socksStates[n], Disabled: d.cfg.Tunnels[n].Disabled, SleepLeft: d.sleepLeft(n)}
		if t, ok := d.tunnels[n]; ok {
			ts.Up, ts.Driver = true, t.DriverName()
			ts.Peers, _ = t.Status()
			ts.Health = d.healthReport(n)
			if ts.Health != nil && ts.Health.MaybeBlocked {
				notes = append(notes, api.WireGuardBlocked(n))
			}
			if tor, ok := t.(tunnel.TorStatus); ok {
				b := tor.Bootstrap()
				ts.Bootstrap = &b
				if b >= 100 {
					ts.Circuit = tor.Circuit()
				}
			}
			if e := t.Err(); e != "" && ts.Error == "" {
				ts.Error = e
			}
			if o, ok := t.(tunnel.Pusher); ok && o.Connected() && d.cfg.Tunnels[n].DNS == "" && len(o.DNS()) == 0 {
				notes = append(notes, check.Note("ovpn.nodns", "Tunnel “{tunnel}”: the OpenVPN server pushed no DNS server; set dns = \"<upstream>\" for it.", "tunnel", n))
			}
		}
		st.Tunnels = append(st.Tunnels, ts)
	}
	for _, r := range d.plan.Routes {
		st.Routes = append(st.Routes, r.String())
		if r.Kind == config.RouteLink && r.Iface == "" {
			st.RoutesDown = append(st.RoutesDown, r.String())
		}
	}
	if g := d.plan.Gateway; g != nil && runtime.GOOS == "linux" {
		st.Gateway = d.gatewayStatus(g)
	}
	for _, g := range d.plan.Groups {
		procs, _ := d.cg.Procs(g.Path)
		gs := api.GroupStatus{Name: g.Name, Procs: len(procs), Apps: d.procNames(procs)}
	rules:
		for _, r := range d.plan.Rules {
			for _, rg := range r.Groups {
				if rg.Path == g.Path {
					gs.Route = ruleRoute(d.plan, r)
					break rules
				}
			}
		}
		st.Groups = append(st.Groups, gs)
	}
	if d.plan.DNS && d.filter != nil {
		fs := &api.DNSFilterStatus{Default: d.cfg.Filter().Default, Routes: map[string]string{}, Rules: map[string]string{},
			Lists: d.filter.Status(), Stats: d.proxy.FilterStats(), Levels: d.filter.Levels()}
		for _, r := range d.plan.Routes {
			if r.Kind != config.RouteBlock {
				fs.Routes[r.String()] = r.Filter
			}
		}
		for _, r := range d.plan.Rules {
			if r.Filter != "" {
				fs.Rules[r.Name] = r.Filter
			}
		}
		st.DNSFilter = fs
	}
	for _, r := range d.plan.Rules {
		line := fmt.Sprintf("%s -> %s", r.Name, ruleRoute(d.plan, r))
		if r.Filter != "" {
			line += ", dns filter " + r.Filter
		}
		st.Rules = append(st.Rules, line)
	}
	st.Notices = uniqueNotes(notes)
	notes = st.Notices
	st.Warnings = check.Texts(notes) // English, for clients that do not know Notices
	return st
}

// procs lists processes whose name contains name, with their route.
func (d *Daemon) procs(name string) []api.ProcRoute {
	pids := d.Backend.Pids()
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []api.ProcRoute{}
	for _, pid := range pids {
		comm, ok := d.Backend.Comm(pid)
		if !ok || !strings.Contains(strings.ToLower(comm), name) {
			continue
		}
		pr := api.ProcRoute{PID: pid, Name: comm}
		if g, ok := d.groupOf(pid); ok {
			pr.Group, pr.Route = g.Name, d.groupRoute(g)
		} else {
			pr.Route = d.plan.DefaultRoute.String() + " (default)"
		}
		out = append(out, pr)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

// inShuntGroup reports whether pid runs inside Shunt's cgroup tree (a
// route group or a waiting group).
func (d *Daemon) inShuntGroup(pid int) bool {
	cg, ok := d.Backend.CgroupOf(pid)
	if !ok {
		return true // gone or unreadable: treat as untrusted
	}
	d.mu.Lock()
	root := d.plan.CgroupRoot
	d.mu.Unlock()
	return under(cg, path.Join(root, "apps"))
}

// under reports whether cgroup cg is dir or below it.
func under(cg, dir string) bool { return cg == dir || strings.HasPrefix(cg, dir+"/") }

// leaveRoute is the route pid would leave by moving: its group's route,
// "block" while the app firewall holds it (or it is gone), the default
// route otherwise – "" when that is direct, which anyone may leave.
// Caller holds d.mu.
func (d *Daemon) leaveRoute(pid int) string {
	cg, ok := d.Backend.CgroupOf(pid)
	if !ok {
		return "block"
	}
	return fromRoute(cg, d.plan, d.groupRoute)
}

// tunnelHopFromDefault reports whether pid sits in the default route only
// (no group, not held by the app firewall) and asks to move into another
// tunnel. That is no escape from the tunnels – traffic stays in one, with
// its kill switch – so it needs no password. Not when Tor is involved
// (leaving Tor costs anonymity; tor-all is the emergency "everything over
// Tor"), and never into direct, a link or block. Caller holds d.mu.
func (d *Daemon) tunnelHopFromDefault(pid int, from, to string) bool {
	if d.torAll != "" || from == "" || from == to {
		return false
	}
	cg, ok := d.Backend.CgroupOf(pid)
	if !ok || !inDefaultRoute(cg, d.plan) {
		return false
	}
	return tunnelHop(d.cfg, from, to)
}

// inDefaultRoute: cg is in no Shunt group and not held by the app firewall.
func inDefaultRoute(cg string, p *engine.Plan) bool {
	for _, g := range p.Groups {
		if under(cg, g.Path) {
			return false
		}
	}
	return !under(cg, path.Join(p.CgroupRoot, "apps", "ask"))
}

// tunnelHop: from and to are both tunnels and neither is Tor.
func tunnelHop(c *config.Config, from, to string) bool {
	if c == nil {
		return false
	}
	for _, s := range []string{from, to} {
		r, err := c.ParseRoute(s)
		if err != nil || r.Kind != config.RouteTunnel || c.Tunnels[r.Tunnel].IsTor() {
			return false
		}
	}
	return true
}

func fromRoute(cg string, p *engine.Plan, groupRoute func(engine.Group) string) string {
	for _, g := range p.Groups {
		if under(cg, g.Path) {
			return groupRoute(g)
		}
	}
	if under(cg, path.Join(p.CgroupRoot, "apps", "ask")) {
		return "block" // held by the app firewall: leaving is an escape
	}
	if p.DefaultRoute.Kind == config.RouteDirect {
		return ""
	}
	return p.DefaultRoute.String()
}

// groupOf returns the Shunt group pid is in. Caller holds d.mu.
func (d *Daemon) groupOf(pid int) (engine.Group, bool) {
	cg, ok := d.Backend.CgroupOf(pid)
	if !ok {
		return engine.Group{}, false
	}
	for _, g := range d.plan.Groups {
		if cg == g.Path || strings.HasPrefix(cg, g.Path+"/") {
			return g, true
		}
	}
	return engine.Group{}, false
}

// procNames returns the distinct program names of pids.
func (d *Daemon) procNames(pids []int) []string {
	seen := map[string]bool{}
	var out []string
	for _, pid := range pids {
		n, ok := d.Backend.Comm(pid)
		if ok && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// statsPath: systemd's StateDirectory (/var/lib/shunt), or next to the
// config for units installed before traffic statistics existed.
func (d *Daemon) statsPath() string { return d.statePath("stats.json") }

// statePath: a file in systemd's StateDirectory, or next to the config.
func (d *Daemon) statePath(name string) string {
	if dir, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":"); dir != "" {
		return filepath.Join(dir, name)
	}
	return filepath.Join(filepath.Dir(d.ConfigPath), name)
}

// filterDir is where blocklists are cached: systemd's CacheDirectory
// (/var/cache/shunt), or next to the config for units installed before the
// DNS filter existed.
func (d *Daemon) filterDir() string {
	if c, _, _ := strings.Cut(os.Getenv("CACHE_DIRECTORY"), ":"); c != "" {
		return filepath.Join(c, "blocklists")
	}
	return filepath.Join(filepath.Dir(d.ConfigPath), "blocklists")
}

// downloadClient: blocklist downloads take the default route (and its DNS).
func (d *Daemon) downloadClient() *http.Client {
	d.mu.Lock()
	var mark uint32
	var port int
	if d.plan != nil && d.plan.DefaultRoute != nil {
		mark, port = d.plan.DefaultRoute.Mark, d.plan.DefaultRoute.DNSPort
	}
	d.mu.Unlock()
	return dnsproxy.RouteHTTPClient(mark, port)
}

// ruleRoute names the route of rule r; a rule that only sets a DNS filter
// leaves its programs on the default route.
func ruleRoute(p *engine.Plan, r engine.Rule) string {
	if r.Route == nil {
		return p.DefaultRoute.String() + " (default)"
	}
	return r.Route.String()
}

// groupRoute is the route of the first rule using g. Caller holds d.mu.
func (d *Daemon) groupRoute(g engine.Group) string {
	for _, r := range d.plan.Rules {
		for _, rg := range r.Groups {
			if rg.Path == g.Path {
				return ruleRoute(d.plan, r)
			}
		}
	}
	return ""
}

func notifyHUP(c chan os.Signal) { signal.Notify(c, syscall.SIGHUP) }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, api.Error{Error: err.Error()})
}

// Cleanup removes every trace of Shunt from the system: rules, routes and
// tables. This disables all kill switches.
func Cleanup() error {
	b := DefaultBackend()
	if b == nil {
		return errors.New("no backend for this platform")
	}
	return b.Cleanup()
}

// adoptable: pid belongs to the caller's user, lives in that user's slice and
// runs in no route yet (so adopting never lets anything out of a route).
func (d *Daemon) adoptable(p *peer, pid int) error {
	if pid <= 1 {
		return errors.New("bad pid")
	}
	st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return err
	}
	uid := -1
	for _, l := range strings.Split(string(st), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "Uid:" {
			uid, _ = strconv.Atoi(f[1])
		}
	}
	if uid < 0 || uint32(uid) != p.uid {
		return errors.New("not the caller's process")
	}
	cg, ok := d.Backend.CgroupOf(pid)
	if !ok {
		return errors.New("no cgroup")
	}
	if !strings.HasPrefix(cg, "user.slice/user-"+strconv.Itoa(uid)+".slice/") {
		return fmt.Errorf("%s is not in the user's slice", cg)
	}
	d.mu.Lock()
	from := fromRoute(cg, d.plan, d.groupRoute)
	d.mu.Unlock()
	if from != "" {
		return fmt.Errorf("already in route %s", from)
	}
	return nil
}

// uniqueNotes drops repeats (the same warning from several routes).
func uniqueNotes(ns []check.Finding) []check.Finding {
	seen := map[string]bool{}
	var out []check.Finding
	for _, n := range ns {
		k := n.Msg + "\x00" + fmt.Sprint(n.Vals)
		if !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	return out
}

// killGroups ends every process in the given groups and returns how many.
func (d *Daemon) killGroups(gs []engine.Group) int {
	n := 0
	for _, g := range gs {
		pids, err := d.cg.Procs(g.Path)
		if err != nil {
			continue
		}
		// cgroup.kill first: shuntd's unit has no CAP_KILL, a plain kill of
		// another user's program fails with EPERM
		if k, ok := d.cg.(interface{ Kill(rel string) error }); ok && len(pids) > 0 && k.Kill(g.Path) == nil {
			n += len(pids)
			continue
		}
		for _, pid := range pids {
			if pr, err := os.FindProcess(pid); err == nil && pr.Kill() == nil {
				n++
			}
		}
	}
	return n
}

// gatewayStatus describes the gateway groups (d.mu held).
func (d *Daemon) gatewayStatus(g *engine.Gateway) *api.GatewayStatus {
	gs := &api.GatewayStatus{IPv6: config.GatewayIPv6Block, Rejected: g.Rejected}
	for _, gr := range g.Groups {
		s := api.GatewayGroupStatus{Name: gr.Name, Route: gr.Route.String(), Ifaces: gr.Ifaces}
		for _, i := range gr.Ifaces {
			if _, err := net.InterfaceByName(i); err == nil {
				s.Present = append(s.Present, i)
			}
		}
		switch gr.Route.Kind {
		case config.RouteTunnel:
			_, s.RouteUp = d.tunnels[gr.Route.Tunnel]
		case config.RouteLink:
			s.RouteUp = gr.Route.Iface != ""
		default:
			s.RouteUp = true
		}
		gs.Groups = append(gs.Groups, s)
	}
	return gs
}

// startGuardFinding: the status note while the eBPF start guard is missing
// (err != nil) and something relies on it: app rules (a starting program's
// first packets) or the app firewall in ask/block mode (an unknown program's
// first packets go out before it is held). With the firewall the level is
// Bad: the promise "nothing goes out until you decide" is broken. The
// reason decides the advice: missing capabilities and the memlock limit are
// a service setup, not the kernel.
func startGuardFinding(err error, appRules bool, fwMode string) (check.Finding, bool) {
	fw := fwMode == config.FirewallAsk || fwMode == config.FirewallBlock
	if err == nil || (!appRules && !fw) {
		return check.Finding{}, false
	}
	var f check.Finding
	switch {
	case errors.Is(err, racebpf.ErrNoCaps):
		f = check.Note("startguard", "eBPF start guard not available: shuntd lacks the capability CAP_BPF ({err}). Programs with an app rule and programs the app firewall should ask about may send their first packets over the default route. The service file (CapabilityBoundingSet) or the way shuntd was started removed it: start shuntd with CAP_BPF and CAP_PERFMON.", "err", err.Error())
	case errors.Is(err, racebpf.ErrUserNS):
		f = check.Note("startguard", "eBPF start guard not available: shuntd runs in a container without eBPF rights on the host ({err}). Programs with an app rule and programs the app firewall should ask about may send their first packets over the default route. Run shuntd on the host, or start such programs with shunt run.", "err", err.Error())
	case errors.Is(err, racebpf.ErrMemlock):
		f = check.Note("startguard", "eBPF start guard not available: the memory lock limit is too low ({err}). Programs with an app rule and programs the app firewall should ask about may send their first packets over the default route. Set LimitMEMLOCK=infinity for the service.", "err", err.Error())
	default:
		f = check.Note("startguard", "eBPF start guard not available ({err}): a program with an app rule may send its first packets over the default route before it is moved into its rule's group. Start such programs with shunt run or a menu entry from shunt desktop, or use a newer kernel (6.1 or later).", "err", err.Error())
	}
	if fw {
		f.Level = check.Bad
	}
	return f, true
}

// portalException tells whether a move into group needs no authorization
// because of a Wi-Fi login page: only the login browser's own group, and only
// while a portal is detected. Any other group still needs manage.
func portalException(state, group, to string) bool {
	return state == captive.Portal && group == engine.CaptiveGroup && to == "direct"
}
