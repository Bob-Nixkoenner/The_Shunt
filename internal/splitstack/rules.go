package splitstack

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/blocklist"
	shuntcfg "github.com/Bob-Nixkoenner/the_shunt/internal/config"
	"github.com/miekg/dns"
)

// networkConf is a network profile, the counterpart of [[network]] in
// shunt.toml: on a matching network it replaces the default route and the
// DNS server of the direct route. The platform reports the network with
// SetNetwork (Windows: SetNetworkMAC with the router's MAC for gateway_mac).
// Android cannot see the router's MAC, so an SSID alone decides there (easy
// to fake: the UI warns when such a profile relaxes the route).
type networkConf struct {
	Name       string   `json:"name"`
	SSID       []string `json:"ssid"`        // Wi-Fi names; empty: any
	GatewayMAC []string `json:"gateway_mac"` // router MAC addresses; empty: any
	Link       string   `json:"link"`        // wifi | mobile | ethernet; "": any
	Default    string   `json:"default"`     // "": keep the config's default
	DirectDNS  string   `json:"direct_dns"`  // "": keep the config's direct_dns
	// Blocklists: the DNS filter lists on this network instead of the
	// config's (absent: keep those; empty: no filter here).
	Blocklists *[]blocklistConf  `json:"blocklists"`
	filter     *blocklist.Filter // built from Blocklists by setRules
}

// ruleConf routes by destination, the counterpart of [[rule]] with
// domain/cidr/port. Selectors of different kinds are ANDed, entries within
// one kind ORed; the first matching rule wins and beats the app rules.
type ruleConf struct {
	Name    string   `json:"name"`
	Apps    []string `json:"apps"`    // empty: every app
	Domains []string `json:"domains"` // "example.com" also matches sub.example.com
	CIDR    []string `json:"cidr"`
	Ports   []string `json:"ports"` // "tcp/22", "udp/6881-6889"
	Route   string   `json:"route"`
	// KeepBlock: the rule opens nothing for apps that are blocked (blockedApp).
	// Without it a rule beats the app's route even when that is "block", as
	// [[rule]] does on the desktop, where the order of the rules decides.
	KeepBlock bool `json:"keep_block,omitempty"`
}

type rule struct {
	name    string
	key     string // name + position: entry in domainAddrs
	apps    map[string]bool
	domains []string
	cidr    []netip.Prefix
	ports   []shuntcfg.PortSel
	route   string

	keepBlock bool
}

func compileRules(rs []ruleConf, check func(string) error) ([]rule, error) {
	var out []rule
	for i, rc := range rs {
		where := rc.Name
		if where == "" {
			where = fmt.Sprintf("#%d", i+1)
		}
		r := rule{name: rc.Name, key: fmt.Sprintf("%s\x00%d", rc.Name, i), route: rc.Route, keepBlock: rc.KeepBlock}
		if err := check(rc.Route); err != nil {
			return nil, fmt.Errorf("rule %s: %w", where, err)
		}
		if len(rc.Domains)+len(rc.CIDR)+len(rc.Ports) == 0 {
			return nil, fmt.Errorf("rule %s: needs domains, cidr or ports (app-only rules go to apps)", where)
		}
		if len(rc.Apps) > 0 {
			r.apps = map[string]bool{}
			for _, a := range rc.Apps {
				r.apps[a] = true
			}
		}
		for _, d := range rc.Domains {
			n := shuntcfg.NormalizeDomain(d)
			if n == "" {
				return nil, fmt.Errorf("rule %s: invalid domain %q", where, d)
			}
			r.domains = append(r.domains, n)
		}
		for _, c := range rc.CIDR {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				a, err2 := netip.ParseAddr(c)
				if err2 != nil {
					return nil, fmt.Errorf("rule %s: %w", where, err)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			r.cidr = append(r.cidr, p.Masked())
		}
		for _, s := range rc.Ports {
			p, err := shuntcfg.ParsePort(s)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", where, err)
			}
			r.ports = append(r.ports, p)
		}
		out = append(out, r)
	}
	return out, nil
}

func matchDomain(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// matches reports whether r applies to a connection of app to dst.
// byDomain says whether dst was answered for one of r's domains.
func (r *rule) matches(app string, proto int, dst netip.AddrPort, byDomain bool) bool {
	if r.apps != nil && !appInSet(r.apps, app) {
		return false
	}
	if len(r.domains) > 0 && !byDomain {
		return false
	}
	if len(r.cidr) > 0 {
		ok := false
		for _, p := range r.cidr {
			ok = ok || p.Contains(dst.Addr().Unmap())
		}
		if !ok {
			return false
		}
	}
	if len(r.ports) > 0 {
		ok := false
		pr := map[int]string{6: "tcp", 17: "udp"}[proto]
		for _, p := range r.ports {
			ok = ok || (p.Proto == pr && dst.Port() >= p.From && dst.Port() <= p.To)
		}
		if !ok {
			return false
		}
	}
	return true
}

// domainRule returns the first rule with a domain matching a DNS name
// asked by app, or nil. Its DNS query goes over the rule's route, like on
// the desktop: the answer then fits the route the connection takes.
func (e *Engine) domainRule(app, name string) *rule {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.rules {
		r := &e.rules[i]
		if len(r.domains) == 0 || (r.apps != nil && !appInSet(r.apps, app)) {
			continue
		}
		if matchDomain(name, r.domains) {
			return r
		}
	}
	return nil
}

// Addresses answered for domain rules are kept like the desktop's nftables
// sets: at least the record's TTL plus grace, 5 min to 2 h.
const (
	domMin   = 5 * time.Minute
	domMax   = 2 * time.Hour
	domGrace = 30 * time.Second
)

// domClientTTL is the most an app may cache a domain rule's answer: the
// entry lives at least TTL+grace, at most domMax, so a client TTL of at most
// domMax-grace always runs out before the entry does (M-02, like the
// desktop's dnsproxy). Otherwise the app keeps using the address after the
// entry is gone and its traffic silently falls back to the default route.
const domClientTTL = uint32((domMax - domGrace) / time.Second)

// capAnswerTTL lowers the TTL of every answer record to at most max; true if
// anything changed.
func capAnswerTTL(resp *dns.Msg, max uint32) bool {
	changed := false
	for _, rr := range resp.Answer {
		if h := rr.Header(); h.Ttl > max {
			h.Ttl = max
			changed = true
		}
	}
	return changed
}

// domainAddrs remembers which addresses DNS answered for which rule (by
// rule.key; a rule set swap keeps entries of rules that stay).
type domainAddrs struct {
	mu sync.Mutex
	m  map[netip.Addr]map[string]time.Time // addr -> rule name -> expiry
}

func (d *domainAddrs) add(ruleName string, resp *dns.Msg, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[netip.Addr]map[string]time.Time{}
	}
	for _, rr := range resp.Answer {
		var a netip.Addr
		switch v := rr.(type) {
		case *dns.A:
			a, _ = netip.AddrFromSlice(v.A.To4())
		case *dns.AAAA:
			a, _ = netip.AddrFromSlice(v.AAAA)
		default:
			continue
		}
		life := time.Duration(rr.Header().Ttl)*time.Second + domGrace
		life = min(max(life, domMin), domMax)
		if d.m[a] == nil {
			d.m[a] = map[string]time.Time{}
		}
		if exp := now.Add(life); exp.After(d.m[a][ruleName]) {
			d.m[a][ruleName] = exp
		}
	}
	if len(d.m) > 20000 { // prune now and then
		for a, rs := range d.m {
			for n, exp := range rs {
				if exp.Before(now) {
					delete(rs, n)
				}
			}
			if len(rs) == 0 {
				delete(d.m, a)
			}
		}
	}
}

func (d *domainAddrs) has(ruleName string, a netip.Addr, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	exp, ok := d.m[a.Unmap()][ruleName]
	return ok && exp.After(now)
}

// ruleFor returns the first destination rule matching a flow, or nil. A
// domain rule that routed the flow before still counts as matching.
func (e *Engine) ruleFor(f *flow) *rule {
	now := time.Now()
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.rules {
		r := &e.rules[i]
		byDomain := len(r.domains) > 0 && (slices.Equal(r.domains, f.domains) || e.domains.has(r.key, f.dst.Addr(), now))
		if r.matches(f.app, f.proto, f.dst, byDomain) && !(r.keepBlock && e.blockedApp(f, r)) {
			return r
		}
	}
	return nil
}

// blockedApp: without rule r the flow would be blocked because of its app.
// The app's own route counts (also link:<kind> while on another kind of
// network), and for a rule for every app the default route too: "block all
// other apps" means the ones nobody has thought of. A rule that names the
// app opens it past a blocking default. An unknown owner may be a blocked
// app: with owner_unknown "drop" it counts as one. e.mu held.
func (e *Engine) blockedApp(f *flow, r *rule) bool {
	route, own := f.pinned, f.pinned != ""
	switch {
	case own:
		route = e.pinnedRoute(route)
	case f.app == "":
		if e.ownerDrop && e.o.Owner != nil {
			return true
		}
	default:
		route, own = appRoute(e.apps, f.app)
	}
	if !own {
		if r.apps != nil {
			return false
		}
		route = e.def
	}
	kind, link := strings.CutPrefix(route, linkPref)
	return route == RouteBlock || (link && (kind != e.link || e.netLost))
}

// matchNetwork returns the first profile for link/ssid, or nil.
func matchNetwork(ns []networkConf, link, ssid, mac string) *networkConf {
	for i, n := range ns {
		if n.Link != "" && n.Link != link {
			continue
		}
		if len(n.SSID) > 0 && (ssid == "" || !contains(n.SSID, ssid)) {
			continue
		}
		if len(n.GatewayMAC) > 0 && (mac == "" || !slices.ContainsFunc(n.GatewayMAC, func(m string) bool { return strings.EqualFold(m, mac) })) {
			continue
		}
		return &ns[i]
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// SetNetwork tells the engine which network the device is on (link: wifi,
// mobile, ethernet or ""; ssid: Wi-Fi name, "" if unknown) and returns the
// name of the matching profile ("" = none). New connections follow the
// profile's default route and direct DNS.
//
// Running connections on the old default route are cut when the default
// changes (and direct DNS flows when the direct DNS server changes): on a
// profile that blocks, nothing may keep going the old way.
func (e *Engine) SetNetwork(link, ssid string) string {
	return e.SetNetworkMAC(link, ssid, "")
}

// SetNetworkMAC is SetNetwork with the MAC address of the default gateway
// ("" if unknown), for profiles with gateway_mac.
func (e *Engine) SetNetworkMAC(link, ssid, mac string) string {
	return e.SetNetworkInfo(NetInfo{Link: link, SSID: ssid, GatewayMAC: mac})
}

// SetNetworkInfo is SetNetwork with all that is known about the network. In a
// new one no tunnel is paused until its check is through (pause.go).
func (e *Engine) SetNetworkInfo(n NetInfo) string { return e.setNetwork(&n) }

// setNetwork applies the network's profile; nil: the network is the same as
// before, only its DNS server may have changed.
func (e *Engine) setNetwork(ni *NetInfo) string {
	e.mu.Lock()
	oldDef, oldDirect, oldLink := e.def, e.direct, e.link
	if ni != nil {
		same := !e.netLost && ni.ID == e.netID && ni.Link == e.link && ni.SSID == e.ssid // but for the access point
		if !same {
			e.proven = nil
		}
		moved := ni.BSSID != e.bssid
		e.netLost = false
		e.link, e.ssid, e.gwMAC, e.netID, e.bssid = ni.Link, ni.SSID, ni.GatewayMAC, ni.ID, ni.BSSID
		if same && moved {
			e.keepTrust(ni.BSSID)
		}
		if !same || moved {
			e.startPauses(!same)
		}
	}
	link, ssid := e.link, e.ssid
	name := e.applyNetwork()
	newDef, newDirect := e.def, e.direct
	e.mu.Unlock()
	n := e.cut(func(f *flow) bool {
		return e.stale(f) || (f.byDefault && newDef != oldDef) || (f.isDNS(e) && f.route == RouteDirect && newDirect != oldDirect) ||
			(f.viaLink != "" && link != oldLink)
	})
	e.afterPause()
	e.kickRetry() // the first network after an offline start comes without NetworkChanged; the DNS server may be new too
	e.logf("network %s %q: profile %q, %d connection(s) cut", link, ssid, name, n)
	return name
}

// applyNetwork picks def and direct from the profile of the current
// network. e.mu held.
func (e *Engine) applyNetwork() string {
	e.def, e.direct, e.filter = e.baseDef, e.baseDirect, e.baseFilter
	n := matchNetwork(e.networks, e.link, e.ssid, e.gwMAC)
	if n == nil {
		e.netName = ""
		return ""
	}
	if n.Default != "" {
		e.def = n.Default
	}
	if a, err := netip.ParseAddr(n.DirectDNS); err == nil {
		e.direct = a
	}
	if n.Blocklists != nil {
		e.filter = n.filter
	}
	e.netName = n.Name
	return n.Name
}

// directDNS is the DNS server of the direct route now.
func (e *Engine) directDNS() netip.Addr {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.direct
}
