// Package splitstack splits the traffic of one TUN device per app across
// routes: direct, block, or one of several WireGuard tunnels at the same
// time, each with its own userspace netstack.
//
// The TUN is terminated in a gVisor network stack and every new connection
// is re-made by this process on its app's route (the model of Rethink DNS /
// firestack). The platform says which app owns a connection (Android: UID
// via ConnectivityManager.getConnectionOwnerUid; Windows: the process from
// the TCP/UDP owner tables) and how sockets reach the real network without
// looping back into the TUN (Android: the app is excluded from its own VPN;
// Windows: sockets bound to the physical interface).
//
// Used by package mobile (Android, gomobile); see docs/ANDROID.md and
// docs/WINDOWS.md.
package splitstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/blocklist"
	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/override"
	"github.com/Bob-Nixkoenner/the_shunt/internal/stats"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Route names, as in shunt.toml.
const (
	RouteDirect = "direct"
	RouteBlock  = "block"
	tunnelPref  = "tunnel:"
	linkPref    = "link:" // link:wifi | link:ethernet | link:mobile
)

// DNSAddr is the DNS server the TUN announces (Android: VpnService.Builder
// .addDnsServer). Queries to it are sent to the DNS server of the route of
// the asking app.
const DNSAddr = "10.111.0.53"

type tunnelConf struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"` // "wireguard" (default), "openvpn" or "tailscale"
	Conf string `json:"conf"`           // wg-quick file, .ovpn text or .ts text
	User string `json:"user,omitempty"` // OpenVPN auth-user-pass
	Pass string `json:"pass,omitempty"`
	// Via: OpenVPN only, the WireGuard tunnel that carries it (multi-hop,
	// see via.go); "" = straight over the network.
	Via string `json:"via,omitempty"`
	// Inbound: ports ("tcp/1716", "udp/1716") accepted from the tunnel and
	// handed on to the device's loopback (inbound.go); InboundFrom: only from
	// these source addresses ("" list = every address in the tunnel).
	Inbound     []string `json:"inbound,omitempty"`
	InboundFrom []string `json:"inbound_from,omitempty"`
	// Disguise (WireGuard): filler packets before each handshake (disguise.go).
	Disguise bool `json:"disguise,omitempty"`
}

type blocklistConf struct {
	Name string `json:"name"`
	Path string `json:"path"` // downloaded by the app
}

type config struct {
	Tunnels   []tunnelConf      `json:"tunnels"`
	Default   string            `json:"default"`    // route for apps without a rule
	Apps      map[string]string `json:"apps"`       // app ID (see Owner) -> route
	DirectDNS string            `json:"direct_dns"` // DNS server for the direct route
	// BlockDoH: well-known DNS-over-HTTPS endpoints get NXDOMAIN, so
	// browsers stay on our DNS (Firefox's canary domain always does)
	BlockDoH bool `json:"block_doh,omitempty"`
	// DNSMode: what happens to apps that ask a DNS server of their own:
	// "allow" (or "") or "redirect"; AppDNS: app ID -> "allow", "redirect"
	// or "block" instead. See dnsmode.go.
	DNSMode string            `json:"dns_mode,omitempty"`
	AppDNS  map[string]string `json:"app_dns,omitempty"`
	// OwnerUnknown: what a connection gets whose owner the platform cannot
	// name (Owner returns "") and that no destination rule routes:
	// "default" (or "") the default route, "drop" blocked (fail closed; the
	// app tries again). Only used with an Owner.
	OwnerUnknown string `json:"owner_unknown,omitempty"`
	// autoDirect: direct_dns was not set; the network's own server
	// (SetSystemDNS) is used when the platform reports one
	autoDirect bool
	MTU        int `json:"mtu"`
	// OnDemand: WireGuard tunnels that no app uses are closed and made
	// again on the first connection (ondemand.go).
	OnDemand bool `json:"on_demand"`
	// DNSServers: asked after the DNS of the route itself, when that one
	// does not answer (dnslist.go); IgnoreTunnelDNS leaves the tunnel's own out.
	DNSServers      []string `json:"dns_servers"`
	IgnoreTunnelDNS bool     `json:"ignore_tunnel_dns"`
	// DNS filter: names on these lists get NXDOMAIN, except for the
	// apps in Unfiltered.
	Blocklists []blocklistConf `json:"blocklists"`
	Unfiltered []string        `json:"unfiltered"`
	// Allow and AllowLists: names (with their subdomains) and lists of names
	// the filter never blocks, for every app. A list file is read like a
	// blocklist, and "@@||name^" counts as an entry.
	Allow      []string        `json:"allow"`
	AllowLists []blocklistConf `json:"allow_lists"`
	// StatsPath: file for traffic totals per tunnel and month
	// (internal/stats); "" counts in memory only.
	StatsPath string `json:"stats_path"`

	// Networks: profiles per Wi-Fi/link (SetNetwork); Rules: routes by
	// destination (domain, CIDR, port), before the app rules. See rules.go.
	Networks []networkConf `json:"networks"`
	Rules    []ruleConf    `json:"rules"`
	// Pauses: tunnels that are not needed at home, see pause.go.
	Pauses []pauseConf `json:"pause,omitempty"`

	// OpenVPN: the openvpn program (Android build, android/build-openvpn.sh)
	// and a private folder for its files. Empty: no OpenVPN tunnels.
	OpenVPN string `json:"openvpn"`
	WorkDir string `json:"work_dir"`
	// TorExe: the Tor program the app brings (libtor.so); PTExe: lyrebird, for
	// bridges. Empty: only Orbot (a Tor client on the phone) can be used.
	TorExe string `json:"tor_exe"`
	PTExe  string `json:"pt_exe"`

	// Panic: the engine starts in panic mode, everything is blocked from the
	// first packet on (the app keeps panic over restarts). SetRules ignores
	// it: only SetPanic lifts panic.
	Panic bool `json:"panic,omitempty"`
}

func parseConfig(js string) (*config, error) {
	c := &config{}
	if err := json.Unmarshal([]byte(js), c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Default == "" {
		c.Default = RouteBlock
	}
	if c.DirectDNS == "" {
		c.DirectDNS, c.autoDirect = fallbackDirect, true
	}
	if _, err := netip.ParseAddr(c.DirectDNS); err != nil {
		return nil, fmt.Errorf("direct_dns: %w", err)
	}
	if c.MTU == 0 {
		c.MTU = 1280
	}
	switch c.OwnerUnknown {
	case "", OwnerDefault, OwnerDrop:
	default:
		return nil, fmt.Errorf("owner_unknown: %q (default | drop)", c.OwnerUnknown)
	}
	if err := checkDNSModes(c.DNSMode, c.AppDNS); err != nil {
		return nil, err
	}
	if len(c.DNSServers) > maxDNSServers {
		return nil, fmt.Errorf("dns_servers: at most %d", maxDNSServers)
	}
	for _, s := range c.DNSServers {
		if _, err := netip.ParseAddr(s); err != nil {
			return nil, fmt.Errorf("dns_servers: %w", err)
		}
	}
	names := map[string]bool{}
	for i, t := range c.Tunnels {
		if t.Name == "" || names[t.Name] {
			return nil, fmt.Errorf("tunnel name %q empty or twice", t.Name)
		}
		switch t.Type {
		case "":
			c.Tunnels[i].Type = typeWireGuard
		case typeWireGuard, typeOpenVPN, typeTailscale, typeTor:
		default:
			return nil, fmt.Errorf("tunnel %q: type %q (wireguard | openvpn | tailscale | tor)", t.Name, t.Type)
		}
		names[t.Name] = true
	}
	check := func(r string) error {
		switch {
		case r == RouteDirect, r == RouteBlock:
			return nil
		case r == linkPref+"wifi", r == linkPref+"ethernet", r == linkPref+"mobile":
			return nil
		case strings.HasPrefix(r, tunnelPref) && names[strings.TrimPrefix(r, tunnelPref)]:
			return nil
		}
		return fmt.Errorf("unknown route %q", r)
	}
	if err := check(c.Default); err != nil {
		return nil, err
	}
	for app, r := range c.Apps {
		if app == "" {
			return nil, errors.New("apps: empty app ID")
		}
		if err := check(r); err != nil {
			return nil, fmt.Errorf("apps[%s]: %w", app, err)
		}
	}
	for _, n := range c.Networks {
		if n.Default != "" {
			if err := check(n.Default); err != nil {
				return nil, fmt.Errorf("network %q: %w", n.Name, err)
			}
		}
		if n.DirectDNS != "" {
			if _, err := netip.ParseAddr(n.DirectDNS); err != nil {
				return nil, fmt.Errorf("network %q: direct_dns: %w", n.Name, err)
			}
		}
		switch n.Link {
		case "", "wifi", "mobile", "ethernet":
		default:
			return nil, fmt.Errorf("network %q: link %q (wifi | mobile | ethernet)", n.Name, n.Link)
		}
	}
	if _, err := compileRules(c.Rules, check); err != nil {
		return nil, err
	}
	if _, err := compilePauses(c); err != nil {
		return nil, err
	}
	return c, nil
}

// Owner returns the app ID of a connection (proto 6 = TCP, 17 = UDP), or
// "" if unknown (then the default route applies, or with owner_unknown
// "drop" the connection is blocked). It runs on the connection's own
// goroutine, never on the one that reads packets from the TUN, so it may
// take a few milliseconds (the Android core retries a failed lookup).
type Owner func(proto int, src, dst netip.AddrPort) string

// Values of owner_unknown.
const (
	OwnerDefault = "default"
	OwnerDrop    = "drop"
)

// Options are the platform's parts.
type Options struct {
	Link  stack.LinkEndpoint // the TUN
	Owner Owner
	Log   func(string)
	// DialDirect opens sockets of the direct route and DNS lookups of
	// WireGuard endpoints; they must not go back into the TUN. nil: net.Dialer.
	DialDirect func(ctx context.Context, network, addr string) (net.Conn, error)
	// DialOn is DialDirect on a socket that can only use one network (its
	// NetInfo.ID) and fails when the device has left it. nil: tunnels never
	// pause (pause.go).
	DialOn func(ctx context.Context, net int64, network, addr string) (net.Conn, error)
	// NewBind makes the UDP socket of a WireGuard tunnel. nil: conn.NewDefaultBind.
	NewBind func() conn.Bind
	// HealthEvery is how often tunnels in use are checked (internal/health).
	// 0: 30 s.
	HealthEvery time.Duration
	// BindUp is called with a tunnel's Bind once its sockets are open
	// (Windows: conn.BindSocketToInterface to leave through the physical
	// interface). nil: nothing.
	BindUp func(conn.Bind) error
	// DNSAskers names the programs (app IDs as Owner returns them, newest
	// first) that asked for name, when app is a resolver that asks for
	// others: Windows' DNS client service (svchost.exe) sends the lookups of
	// every program itself. It may wait briefly for the platform to learn
	// who asked; arrived is when the query came in. nil, or no askers: the
	// query takes the route of app itself (see askedRoute).
	DNSAskers func(app, name string, arrived time.Time) []string
	// Observer watches DNS and new connections (observe.go); nil: nothing.
	Observer Observer
}

// Engine runs while the VPN is up.
type Engine struct {
	o        Options
	stack    *stack.Stack
	tunMu    sync.RWMutex // guards the tunnel map (slots are swapped, see ondemand.go)
	wakeMu   sync.Mutex   // one wake-up at a time
	tunnels  map[string]*wgTunnel
	closed   bool // tunMu: closeTunnels ran, no new tunnel may take a slot
	mtu      int
	dns      netip.Addr
	onDemand atomic.Bool
	dnsGood  dnsGoods
	ovpnExe  string // openvpn program, "" = none
	torExe   string // built-in Tor, "" = none
	ptExe    string // lyrebird, "" = none
	workDir  string

	mu         sync.RWMutex
	apps       map[string]string
	def        string     // default route now (network profile applied)
	direct     netip.Addr // DNS of the direct route now
	baseDef    string     // from the config, without profile
	baseDirect netip.Addr
	blockDoH   bool   // see config.BlockDoH
	dnsDef     string // config.DNSMode
	appDNS     map[string]string
	ownerDrop  bool       // config.OwnerUnknown == "drop"
	autoDirect bool       // the config names no direct DNS
	sysDNS     netip.Addr // the network's DNS server (SetSystemDNS), invalid = none
	rules      []rule
	// DNS servers after the route's own one, and whether the tunnels' own are left out
	dnsExtra        []netip.Addr
	ignoreTunnelDNS bool
	networks        []networkConf
	link, ssid      string  // current network (SetNetwork)
	gwMAC           string  // MAC of its default gateway, "" = unknown
	netName         string  // matching profile, "" = none
	net             NetInfo // as given to SetNetworkInfo
	netLost         bool    // NetworkLost, until the next SetNetworkInfo
	// paused tunnels (pause.go)
	pauses     []*pauseRule
	paused     map[string]pauseTrust
	pauseState map[string]pauseStatus
	pauseGen   int // counts networks and rule sets: a check of an old one counts for nothing
	pauseEnd   bool
	pausePanic bool            // panic as startPauses saw it
	pauseCtx   context.Context // of the checks, ends with the network
	stopPause  context.CancelFunc
	proofMu    sync.Mutex // one proof at a time
	pauseWG    sync.WaitGroup
	domains    domainAddrs
	filter     *blocklist.Filter // the one in force: baseFilter or the network's (applyNetwork)
	baseFilter *blocklist.Filter
	listErrs   listErrors // lists of the config that could not be read
	unfiltered map[string]bool
	// extFilter/extLevel: a filter kept up to date by the platform
	// (SetFilter), used while the config names no blocklists itself.
	extFilter  *blocklist.Filter
	extLevel   string
	recent     []blockedQuery // newest last, at most recentBlocked
	flows      atomic.Int64
	blocked    atomic.Int64
	dnsBlocked atomic.Int64
	// bytes outside the tunnels (direct to the internet / local network)
	wayDirect, wayLAN wayCount
	stop              sync.Once
	ov                override.State
	actMu             sync.Mutex
	active            map[*flow][]net.Conn // running flows (see track)
	passTimer         *time.Timer
	stopHealth        context.CancelFunc
	healthDone        chan struct{}
	retryKick         chan struct{} // retry.go: try the failed tunnels now
	retryDone         chan struct{}
	book              *stats.Book

	// observer queue (observe.go)
	obs        chan obsItem
	obsDone    chan struct{}
	obsMu      sync.RWMutex // guards close(obs) against late sends
	obsClosed  bool
	obsDropped atomic.Int64
}

// New starts the tunnels and takes over the TUN (o.Link; the platform
// closes the device itself after Stop). Tunnels that fail to come up are
// reported in Status and tried again (retry.go); apps routed to them are
// blocked meanwhile (fail closed), never sent direct.
func New(o Options, configJSON string) (*Engine, error) {
	c, err := parseConfig(configJSON)
	if err != nil {
		return nil, err
	}
	if o.DialDirect == nil {
		var d net.Dialer
		o.DialDirect = d.DialContext
	}
	if o.NewBind == nil {
		o.NewBind = conn.NewDefaultBind
	}
	if o.DialOn != nil { // tunnels can pause: their server is asked for a proof (pause.go)
		newBind := o.NewBind
		o.NewBind = func() conn.Bind { return &gateBind{Bind: newBind()} }
	}
	e := &Engine{o: o, tunnels: map[string]*wgTunnel{}, retryKick: make(chan struct{}, 1), mtu: c.MTU, dns: netip.MustParseAddr(DNSAddr), ovpnExe: c.OpenVPN, workDir: c.WorkDir, torExe: c.TorExe, ptExe: c.PTExe}
	if c.Panic { // before the stack takes over the TUN: no packet gets past it
		e.ov.SetPanic(true)
		e.logf("starting in panic mode: everything blocked")
	}
	book, err := stats.Open(c.StatsPath)
	if err != nil {
		e.logf("traffic statistics in memory only: %v", err)
		book, _ = stats.Open("")
	}
	e.book = book
	if err := e.setRules(c); err != nil {
		return nil, err
	}
	// tunnels with "via" after the ones that carry them
	ordered := make([]tunnelConf, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		if t.Via == "" {
			ordered = append(ordered, t)
		}
	}
	for _, t := range c.Tunnels {
		if t.Via != "" {
			ordered = append(ordered, t)
		}
	}
	var failed []failedTunnel
	for _, t := range ordered {
		maySleep := len(t.Inbound) == 0 && onDemandEligible(t, c.Tunnels)
		if c.OnDemand && maySleep {
			if _, err := parseWG(t.Conf); err == nil { // a broken file is shown as an error now, not at the first use
				e.setTunnel(t.Name, dormantTunnel(t.Name, t.Conf, t.Disguise))
				continue
			}
		}
		wt, err := e.startTunnel(context.Background(), t, maySleep)
		if err != nil {
			e.logf("tunnel %s: %v", t.Name, err)
			if e.retryable(t, c.Tunnels) {
				failed = append(failed, failedTunnel{t, maySleep})
			}
		}
		e.setTunnel(t.Name, wt)
		// a new userspace tunnel starts at zero: count from the first byte
		e.book.Observe(t.Name, 0, 0, time.Now())
	}
	e.startObserver() // before the stack: its flows read e.obs
	s, err := newStack(o.Link, e)
	if err != nil {
		e.stopObserver()
		e.closeTunnels()
		return nil, err
	}
	e.stack = s
	if o.HealthEvery == 0 {
		o.HealthEvery = 30 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.stopHealth, e.healthDone, e.retryDone = cancel, make(chan struct{}), make(chan struct{})
	go e.healthLoop(ctx, o.HealthEvery)
	go e.retryLoop(ctx, failed)
	e.logf("started: %d tunnel(s), default %s", len(c.Tunnels), c.Default)
	return e, nil
}

// SetRules swaps default route and app rules without restarting (same JSON
// format; tunnels in it are ignored). Running connections whose route or DNS
// mode changed are cut, all others stay.
func (e *Engine) SetRules(configJSON string) error {
	c, err := parseConfig(configJSON)
	if err != nil {
		return err
	}
	routes := append([]string{c.Default}, values(c.Apps)...)
	for _, n := range c.Networks {
		routes = append(routes, n.Default)
	}
	for _, r := range c.Rules {
		routes = append(routes, r.Route)
	}
	for _, p := range c.Pauses {
		routes = append(routes, tunnelPref+p.Tunnel)
	}
	for _, r := range routes {
		if n, ok := strings.CutPrefix(r, tunnelPref); ok && e.tunnel(n) == nil {
			return fmt.Errorf("tunnel %q is not running, restart the VPN", n)
		}
	}
	if err := e.setRules(c); err != nil {
		return err
	}
	if !c.OnDemand {
		go e.wakeAll()
	}
	return nil
}

func values(m map[string]string) []string {
	var v []string
	for _, x := range m {
		v = append(v, x)
	}
	return v
}

func (e *Engine) setRules(c *config) error {
	apps := map[string]string{}
	for k, v := range c.Apps {
		apps[k] = v
	}
	var bad listErrors
	filter := buildFilter(c.Blocklists, c.Allow, c.AllowLists, &bad)
	// a network with its own lists gets its own filter; an empty one filters
	// nothing there (not the platform's lists either, see blockedName)
	nets := slices.Clone(c.Networks)
	for i := range nets {
		if nets[i].Blocklists == nil {
			continue
		}
		f := buildFilter(*nets[i].Blocklists, c.Allow, c.AllowLists, &bad)
		if f == nil {
			f = blocklist.NewFilter(map[string][]*blocklist.List{filterLevel: nil}, nil)
		}
		nets[i].filter = f
	}
	unf := map[string]bool{}
	for _, u := range c.Unfiltered {
		unf[u] = true
	}
	rules, err := compileRules(c.Rules, func(string) error { return nil })
	if err != nil {
		return err
	}
	pauses, err := compilePauses(c)
	if err != nil {
		return err
	}
	for _, b := range bad {
		if b.Old {
			e.logf("DNS filter: list %s cannot be read, its names from before stay in force: %s", b.Name, b.Error)
		} else {
			e.logf("DNS filter: list %s skipped: %s", b.Name, b.Error)
		}
	}
	e.mu.Lock()
	e.apps, e.baseFilter, e.unfiltered, e.rules, e.networks = apps, filter, unf, rules, nets
	e.listErrs = bad
	e.baseDef, e.baseDirect = c.Default, netip.MustParseAddr(c.DirectDNS)
	e.autoDirect, e.blockDoH = c.autoDirect, c.BlockDoH
	e.dnsDef, e.appDNS = c.DNSMode, c.AppDNS
	e.ownerDrop = c.OwnerUnknown == OwnerDrop
	if c.autoDirect && e.sysDNS.IsValid() {
		e.baseDirect = e.sysDNS
	}
	e.dnsExtra, e.ignoreTunnelDNS = nil, c.IgnoreTunnelDNS
	for _, s := range c.DNSServers {
		e.dnsExtra = append(e.dnsExtra, netip.MustParseAddr(s))
	}
	e.onDemand.Store(c.OnDemand)
	e.applyNetwork()
	if e.pauseCtx == nil || !samePauses(e.pauses, pauses) {
		e.pauses = pauses
		e.startPauses(true)
	}
	e.mu.Unlock()
	if n := e.cut(e.stale); n > 0 {
		e.logf("rules changed: %d connection(s) cut", n)
	}
	return nil
}

const filterLevel = "on"

// listError is a list of the config that could not be read.
type listError struct {
	Name  string `json:"name"`
	Error string `json:"error"`
	Old   bool   `json:"old,omitempty"` // the names read before are still in force
	path  string
}

type listErrors []listError

// add notes a list once: networks often name the same lists as the config.
func (es *listErrors) add(b blocklistConf, old bool, err error) {
	if !slices.ContainsFunc(*es, func(x listError) bool { return x.path == b.Path }) {
		*es = append(*es, listError{Name: b.Name, Error: err.Error(), Old: old, path: b.Path})
	}
}

// buildFilter loads lists into one filter (nil without lists). allow and
// allowLists are names that are never blocked.
//
// A list that cannot be read never fails the whole: without the VPN (or with
// the old rules) the apps would be worse off than without one list. It keeps
// the names read before, if there are any (loadList), else it is left out;
// bad says which.
func buildFilter(bs []blocklistConf, allow []string, allowLists []blocklistConf, bad *listErrors) *blocklist.Filter {
	if len(bs) == 0 {
		return nil
	}
	load := func(cs []blocklistConf, allow bool) (ls []*blocklist.List) {
		for _, b := range cs {
			l, err := loadList(b, allow)
			if err != nil {
				bad.add(b, l != nil, err)
			}
			if l != nil {
				ls = append(ls, l)
			}
		}
		return ls
	}
	var names []string
	for _, a := range allow {
		if n := blocklist.Normalize(a); n != "" {
			names = append(names, n)
		}
	}
	f := blocklist.NewFilter(map[string][]*blocklist.List{filterLevel: load(bs, false)}, names)
	return f.WithAllowLists(load(allowLists, true))
}

// lists caches parsed blocklists by path: SetRules runs on every rule
// change in the app, and parsing 100k names each time would stall it.
var lists struct {
	sync.Mutex
	m map[string]cachedList
}

type cachedList struct {
	mod  time.Time
	size int64
	l    *blocklist.List
}

// loadList reads a list. With an error the list is the one read before from
// this file (a broken download must not switch working protection off), nil
// if there is none. An empty or missing allowlist is no error (nil, nil): it
// allows nothing.
func loadList(b blocklistConf, allow bool) (*blocklist.List, error) {
	key, parse := b.Path, blocklist.Parse
	if allow {
		key, parse = key+"\x00allow", blocklist.ParseAllow
	}
	lists.Lock()
	defer lists.Unlock()
	c, cached := lists.m[key]
	l, st, err := func() (*blocklist.List, os.FileInfo, error) {
		f, err := os.Open(b.Path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, nil, err
		}
		if cached && c.mod.Equal(st.ModTime()) && c.size == st.Size() && c.l.Name == b.Name {
			return c.l, st, nil
		}
		l, err := parse(b.Name, f)
		return l, st, err
	}()
	if allow && (errors.Is(err, blocklist.ErrEmpty) || errors.Is(err, os.ErrNotExist)) {
		delete(lists.m, key)
		return nil, nil
	}
	if err != nil {
		return c.l, err
	}
	if lists.m == nil {
		lists.m = map[string]cachedList{}
	}
	lists.m[key] = cachedList{st.ModTime(), st.Size(), l}
	return l, nil
}

// blockedName returns the list that blocks a DNS name for an app, or "".
// A pass (override) lets everything through, the filter too.
func (e *Engine) blockedName(app, name string) string {
	if e.ov.Passing(time.Now()) {
		return ""
	}
	e.mu.RLock()
	f, level, skip := e.filter, filterLevel, appInSet(e.unfiltered, app)
	if f == nil {
		f, level = e.extFilter, e.extLevel
	}
	e.mu.RUnlock()
	if f == nil || skip {
		return ""
	}
	list := f.Check(level, blocklist.Normalize(name))
	if list != "" {
		e.noteBlocked(app, name, level, list)
	}
	return list
}

// SetFilter swaps the DNS filter kept by the platform (downloaded lists):
// names on the lists of level are answered NXDOMAIN. nil = no filter.
func (e *Engine) SetFilter(f *blocklist.Filter, level string) {
	e.mu.Lock()
	e.extFilter, e.extLevel = f, level
	e.mu.Unlock()
}

const recentBlocked = 50

type blockedQuery struct {
	Time  time.Time `json:"time"`
	Name  string    `json:"name"`
	Level string    `json:"level"`
	List  string    `json:"list"`
	Route string    `json:"route"` // the app that asked
}

func (e *Engine) noteBlocked(app, name, level, list string) {
	q := blockedQuery{Time: time.Now(), Name: strings.TrimSuffix(strings.ToLower(name), "."), Level: level, List: list, Route: app}
	e.mu.Lock()
	if len(e.recent) >= recentBlocked {
		e.recent = append(e.recent[:0], e.recent[1:]...)
	}
	e.recent = append(e.recent, q)
	e.mu.Unlock()
}

// routeFor picks the route of a connection: destination rules, then the
// app's rule, then the default (of the network profile).
// byDefault: the route is the default, so it changes with the network.
func (e *Engine) routeFor(f *flow, isDNS bool) (route string, byDefault bool) {
	if !isDNS {
		if r := e.ruleFor(f); r != nil {
			f.domains = r.domains
			return r.route, false
		}
	}
	if f.pinned != "" {
		return e.pinnedRoute(f.pinned), false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if r, ok := appRoute(e.apps, f.app); ok && f.app != "" {
		return r, false
	}
	return e.def, true
}

// pinnedRoute checks the route a process was started in: one that does not
// exist (any more) blocks, never falls back to another route.
func (e *Engine) pinnedRoute(r string) string {
	switch {
	case r == RouteDirect, r == RouteBlock,
		r == linkPref+"wifi", r == linkPref+"ethernet", r == linkPref+"mobile":
		return r
	}
	if n, ok := strings.CutPrefix(r, tunnelPref); ok && e.tunnel(n) != nil {
		return r
	}
	return RouteBlock
}

// fallbackDirect is the direct route's DNS server when neither the config
// nor the network names one.
const fallbackDirect = "1.1.1.1"

// SetSystemDNS tells the engine the DNS server the network hands out (DHCP;
// invalid = none). When the config names no direct DNS, the direct route
// asks it, as on Linux (the system's resolvers): names only the router
// knows (fritz.box, the NAS) keep working.
func (e *Engine) SetSystemDNS(a netip.Addr) {
	e.mu.Lock()
	if a == e.sysDNS {
		e.mu.Unlock()
		return
	}
	e.sysDNS = a
	if e.autoDirect {
		e.baseDirect = netip.MustParseAddr(fallbackDirect)
		if a.IsValid() {
			e.baseDirect = a
		}
	}
	e.mu.Unlock()
	e.logf("network DNS %s", a)
	e.setNetwork(nil) // applies it, cuts direct DNS flows of the old server
}

// NetworkChanged re-opens the WireGuard sockets after the physical network
// changed (Wi-Fi <-> mobile data): sockets of the old network do not move
// along, so tunnels would stall until the next restart. Tunnels that failed
// to start are tried again (retry.go).
func (e *Engine) NetworkChanged() {
	defer e.kickRetry()
	// the snapshot: slots are swapped meanwhile (on demand). A tunnel closed
	// under our hands is fine, its device ignores the rebind.
	for _, t := range e.allTunnels() {
		if t.isOVPN() {
			if ot := t.ovpnTunnel(); ot != nil {
				ot.NetworkChanged()
			}
			continue
		}
		if t.dev == nil || t.isTor() {
			continue
		}
		if err := t.dev.BindUpdate(); err != nil {
			e.logf("tunnel %s: rebind: %v", t.name, err)
			continue
		}
		if err := e.bindUp(t); err != nil {
			e.logf("tunnel %s: %v", t.name, err)
		}
	}
}

// Resumed starts the WireGuard sessions over after the machine slept. Go's
// clock does not count the sleep on Windows, so wireguard-go takes its keys
// for fresh while the server dropped them long ago: traffic stalls until a
// timeout (15-30 s). Down/Up drops the keys; a new handshake follows at once
// (keepalive) or with the first packet.
func (e *Engine) Resumed() {
	n := 0
	for _, t := range e.allTunnels() {
		if t.isOVPN() || t.isTor() || t.dev == nil {
			continue
		}
		if err := t.dev.Down(); err != nil {
			e.logf("tunnel %s: down: %v", t.name, err)
		}
		if err := t.dev.Up(); err != nil {
			e.logf("tunnel %s: up: %v", t.name, err)
			continue
		}
		if err := e.bindUp(t); err != nil {
			e.logf("tunnel %s: %v", t.name, err)
		}
		n++
	}
	e.kickRetry()
	e.logf("resumed from sleep: %d tunnel(s) start new sessions", n)
}

// SetPanic blocks everything at once, running connections included.
func (e *Engine) SetPanic(on bool) {
	e.ov.SetPanic(on)
	e.panicChanged()
	if on {
		n := e.cut(func(*flow) bool { return true })
		e.logf("panic: everything blocked, %d connections cut", n)
	} else {
		e.afterPause()
		e.logf("panic lifted")
	}
}

// Pass lets everything through (direct, no tunnels, no blocks, no DNS
// filter) for d, clamped to 1..60 minutes; d <= 0 ends it. When it ends,
// connections opened because of it are cut, so nothing keeps running
// unprotected. Returns the end (zero: ended).
func (e *Engine) Pass(d time.Duration) time.Time {
	now := time.Now()
	until := e.ov.Pass(d, now)
	e.actMu.Lock()
	if e.passTimer != nil {
		e.passTimer.Stop()
	}
	if !until.IsZero() {
		e.passTimer = time.AfterFunc(until.Sub(now), e.endPass)
	}
	e.actMu.Unlock()
	if until.IsZero() {
		e.endPass()
	} else {
		e.logf("pass: everything direct until %s", until.Format("15:04:05"))
	}
	return until
}

func (e *Engine) endPass() {
	if e.ov.Passing(time.Now()) {
		return // extended meanwhile
	}
	n := e.cut(func(f *flow) bool { return f.pass })
	e.logf("pass ended, %d direct connections cut", n)
}

// ResetStats deletes the traffic totals.
func (e *Engine) ResetStats() error { return e.book.Reset() }

// Stop ends everything; the Engine cannot be started again.
func (e *Engine) Stop() {
	e.stop.Do(func() {
		e.endPauses()
		if e.stopHealth != nil {
			e.stopHealth()
			<-e.healthDone
			<-e.retryDone
		}
		e.actMu.Lock()
		if e.passTimer != nil {
			e.passTimer.Stop()
		}
		e.actMu.Unlock()
		if e.stack != nil {
			e.stack.Close()
			e.stack.Wait()
		}
		e.closeTunnels()
		e.stopObserver()
		if err := e.book.Close(); err != nil {
			e.logf("traffic statistics: %v", err)
		}
		e.logf("stopped")
	})
}

// TorNewIdentity asks the built-in Tor of the tunnel for new circuits ("" = done).
func (e *Engine) TorNewIdentity(name string) string {
	t := e.tunnel(name)
	if t == nil || t.tor == nil || t.tor.proc == nil {
		return "no built-in Tor on this tunnel"
	}
	if err := t.tor.proc.NewIdentity(); err != nil {
		return err.Error()
	}
	return ""
}

// TorStart makes the built-in Tor of the tunnel start now (it waits a few
// seconds after a failure) ("" = done, else the reason). Tor tunnels never
// sleep on demand: the program starts with the engine; this only ends a wait.
func (e *Engine) TorStart(name string) string {
	t := e.tunnel(name)
	if t == nil || t.tor == nil || t.tor.proc == nil {
		if t != nil && t.err != "" {
			return t.err
		}
		return "no built-in Tor on this tunnel"
	}
	t.tor.Start()
	return ""
}

func (e *Engine) closeTunnels() {
	e.tunMu.Lock()
	e.closed = true
	e.tunMu.Unlock()
	for _, t := range e.allTunnels() {
		t.close()
	}
}

type tunnelStatus struct {
	Name      string             `json:"name"`
	Type      string             `json:"type"` // wireguard | openvpn | tailscale
	Via       string             `json:"via,omitempty"`
	Up        bool               `json:"up"`
	Idle      bool               `json:"idle,omitempty"` // asleep (on demand): made on the first connection
	Error     string             `json:"error,omitempty"`
	Bootstrap int                `json:"bootstrap,omitempty"` // built-in Tor: 0..100 (absent for others)
	Circuit   *tunnel.TorCircuit `json:"circuit,omitempty"`   // built-in Tor, once through: exit and hops
	Handshake int64              `json:"handshake"`           // unix seconds, 0 = never
	RX        int64              `json:"rx"`
	TX        int64              `json:"tx"`
	Health    health.Report      `json:"health"`
	Pause     *pauseStatus       `json:"pause,omitempty"` // tunnels with a pause rule (pause.go)
}

type status struct {
	Tunnels    []tunnelStatus `json:"tunnels"`
	Flows      int64          `json:"flows"`                // connections handled since start
	Blocked    int64          `json:"blocked"`              // of those, blocked
	DNSBlocked int64          `json:"dns_blocked"`          // names answered NXDOMAIN by the filter
	DNSRecent  []blockedQuery `json:"dns_recent,omitempty"` // the last ones, newest first
	Time       int64          `json:"time"`
	// Traffic per tunnel and "total": this month, last month, all.
	Traffic  map[string]stats.Summary `json:"traffic"`
	Override override.Status          `json:"override"`
	Network  string                   `json:"network"` // matching profile, "" = none
	Default  string                   `json:"default"` // default route now (with the profile)
	// FilterErrors: DNS filter lists that could not be read (skipped, or "old").
	FilterErrors []listError `json:"filter_errors,omitempty"`
}

// History returns the traffic and DNS-block history for a range ("1h", "24h",
// "7d", "30d") as JSON (stats.History).
func (e *Engine) History(rng string) string {
	b, _ := json.Marshal(e.book.History(rng, time.Now()))
	return string(b)
}

// Status returns the state as JSON.
func (e *Engine) Status() string {
	st := status{Flows: e.flows.Load(), Blocked: e.blocked.Load(), DNSBlocked: e.dnsBlocked.Load(), Time: time.Now().Unix(),
		Traffic: e.book.Summaries(time.Now()), Override: e.ov.Status(time.Now())}
	for _, t := range e.allTunnels() {
		st.Tunnels = append(st.Tunnels, t.status())
	}
	sort.Slice(st.Tunnels, func(i, j int) bool { return st.Tunnels[i].Name < st.Tunnels[j].Name }) // map order: cards would jump
	e.mu.RLock()
	st.Network, st.Default, st.FilterErrors = e.netName, e.def, e.listErrs
	for i := range st.Tunnels {
		if p, ok := e.pauseState[st.Tunnels[i].Name]; ok {
			st.Tunnels[i].Pause = &p
		}
	}
	for i := len(e.recent) - 1; i >= 0; i-- {
		st.DNSRecent = append(st.DNSRecent, e.recent[i])
	}
	e.mu.RUnlock()
	b, _ := json.Marshal(st)
	return string(b)
}

func (e *Engine) logf(f string, a ...any) {
	if e.o.Log != nil {
		e.o.Log(fmt.Sprintf(f, a...))
	}
}

// CheckWireGuard validates a wg-quick file (import in an app) and returns
// a short JSON summary: addresses, DNS, endpoints, allowed (the ranges behind
// the tunnel, AllowedIPs).
func CheckWireGuard(conf string) (string, error) {
	c, err := parseWG(conf)
	if err != nil {
		return "", err
	}
	if len(c.Peers) == 0 {
		return "", errors.New("no [Peer] in the file")
	}
	if len(c.Addresses) == 0 {
		return "", errors.New("no Address in [Interface]")
	}
	sum := struct {
		Addresses []string `json:"addresses"`
		DNS       []string `json:"dns"`
		Endpoints []string `json:"endpoints"`
		Allowed   []string `json:"allowed"`
	}{DNS: c.DNS}
	for _, a := range c.Addresses {
		sum.Addresses = append(sum.Addresses, a.String())
	}
	for _, p := range c.Peers {
		sum.Endpoints = append(sum.Endpoints, p.Endpoint)
		for _, a := range p.AllowedIPs {
			sum.Allowed = append(sum.Allowed, a.String())
		}
	}
	b, _ := json.Marshal(sum)
	return string(b), nil
}

// MTU returns the TUN MTU of a config (for the platform's link endpoint).
func MTU(configJSON string) (int, error) {
	c, err := parseConfig(configJSON)
	if err != nil {
		return 0, err
	}
	return c.MTU, nil
}
