package splitstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
	"golang.zx2c4.com/wireguard/device"
)

// A tunnel that is not needed in some Wi-Fi networks (the tunnel into the
// home network, at home) pauses there: whatever is routed to it (app routes,
// the default route, destination rules) goes direct, and it may fall asleep.
//
//   - Only the routes change. A tunnel that carries others (via) or accepts
//     ports from inside (inbound) keeps running, the tunnels in it with it.
//   - Trust is per network and per tunnel, and needs a check: "handshake",
//     the tunnel's own server answers at an address of the home network, on
//     this very Wi-Fi (wgproof.go), besides the name; or "name", the name
//     (and access point) alone, which anybody can copy.
//   - Everything else means "not trusted": no name, no answer, no DialOn. The
//     tunnel is used then and Status says why.
//
// Nothing goes direct in another network, not even for a moment: a direct
// connection because of a pause is made on a socket that is bound to the
// trusted network (Options.DialOn) and dies with it, whenever the platform
// gets around to telling us. A new network starts without trust, and the
// check runs while the tunnel is already in use again.

const (
	checkHandshake = "handshake"
	checkName      = "name"
)

type pauseConf struct {
	Tunnel string     `json:"tunnel"`
	WiFi   []wifiConf `json:"wifi"`
	Check  string     `json:"check"` // "handshake" | "name"
	// Endpoint: where the tunnel's server is reached inside the home network
	// ("192.168.178.2:51820"); for "handshake". Private addresses only: a
	// public one answers from everywhere.
	Endpoint string `json:"endpoint,omitempty"`
	// DNS: the server that answers while the tunnel is paused (the home
	// network's Pi-hole); "" = the one of the direct route.
	DNS string `json:"dns,omitempty"`
}

// wifiConf is one Wi-Fi network, as the platform names it in NetInfo.
type wifiConf struct {
	SSID  string   `json:"ssid"`
	BSSID []string `json:"bssid,omitempty"` // only these access points; empty: any
}

type pauseRule struct {
	pauseConf
	wg  *wgconf.Config // for the handshake
	dns netip.Addr
	raw string // the tunnel's file: a new key is a new rule
}

// NetInfo is the network the device is on.
type NetInfo struct {
	// ID is the platform's handle of this connection to the network (Android:
	// Network.getNetworkHandle), 0 = unknown. Options.DialOn gets it back.
	ID         int64
	Link       string // wifi, mobile, ethernet or ""
	SSID       string // name of the Wi-Fi (or what the platform uses for it), "" = unknown
	BSSID      string // its access point, "" = unknown
	GatewayMAC string // of the default gateway, "" = unknown
}

// pauseTrust: the tunnel is paused on network net.
type pauseTrust struct {
	net int64
	dns netip.Addr
}

// pauseStatus is what the UI shows for a tunnel with a pause rule.
type pauseStatus struct {
	// State: "paused"; or why not: "elsewhere" (not on one of its Wi-Fi
	// networks), "no_name" (the platform does not say which Wi-Fi this is),
	// "other_ap" (right name, unknown access point), "checking", "no_answer",
	// "slow" (MS: the best time), "unsupported".
	State string `json:"state"`
	MS    int64  `json:"ms,omitempty"` // time of the server's answer
}

// Times between two checks (vars for the tests). A trusted network is
// checked again and again: another access point can take over unnoticed.
var (
	pauseRecheck  = time.Minute
	pauseRetryMin = 5 * time.Second
	pauseRetryMax = 5 * time.Minute
)

func compilePauses(c *config) ([]*pauseRule, error) {
	var out []*pauseRule
	seen := map[string]bool{}
	for _, pc := range c.Pauses {
		bad := func(f string, a ...any) error { return fmt.Errorf("pause %q: %s", pc.Tunnel, fmt.Sprintf(f, a...)) }
		i := slices.IndexFunc(c.Tunnels, func(t tunnelConf) bool { return t.Name == pc.Tunnel })
		if i < 0 {
			return nil, bad("no such tunnel")
		}
		t := c.Tunnels[i]
		if seen[t.Name] {
			return nil, bad("twice")
		}
		seen[t.Name] = true
		if t.Type == typeTor {
			return nil, bad("Tor is no way into a home network, it never pauses")
		}
		if len(pc.WiFi) == 0 {
			return nil, bad("needs a Wi-Fi network")
		}
		for _, w := range pc.WiFi {
			if w.SSID == "" || slices.Contains(w.BSSID, "") {
				return nil, bad("wifi: empty ssid or bssid")
			}
		}
		p := &pauseRule{pauseConf: pc, raw: t.Conf}
		if pc.DNS != "" {
			a, err := netip.ParseAddr(pc.DNS)
			if err != nil {
				return nil, bad("dns: %v", err)
			}
			p.dns = a
		}
		switch pc.Check {
		case checkName:
		case checkHandshake:
			if t.Type != typeWireGuard {
				return nil, bad("check %q works with WireGuard only", pc.Check)
			}
			ap, err := netip.ParseAddrPort(pc.Endpoint)
			if err != nil {
				return nil, bad("endpoint: %v", err)
			}
			if !ap.Addr().Unmap().IsPrivate() || ap.Port() == 0 {
				return nil, bad("endpoint %s: needs an address of the home network (192.168.x.x, 10.x.x.x, 172.16-31.x.x, fd…) and a port", pc.Endpoint)
			}
			// a broken file shows as the tunnel's error; here it only means: no proof
			p.wg, _ = parseWG(t.Conf)
		default:
			return nil, bad("check %q (handshake | name)", pc.Check)
		}
		out = append(out, p)
	}
	return out, nil
}

func samePauses(a, b []*pauseRule) bool {
	return slices.EqualFunc(a, b, func(x, y *pauseRule) bool {
		return x.raw == y.raw && x.Tunnel == y.Tunnel && x.Check == y.Check && x.Endpoint == y.Endpoint && x.DNS == y.DNS &&
			slices.EqualFunc(x.WiFi, y.WiFi, func(v, w wifiConf) bool { return v.SSID == w.SSID && slices.Equal(v.BSSID, w.BSSID) })
	})
}

// fits: whether n is one of the rule's Wi-Fi networks by name ("" = yes,
// else the state to show).
func (p *pauseRule) fits(n NetInfo) string {
	if n.Link != "wifi" {
		return "elsewhere"
	}
	if n.SSID == "" {
		return "no_name"
	}
	why := "elsewhere"
	for _, w := range p.WiFi {
		switch {
		case w.SSID != n.SSID:
		case len(w.BSSID) == 0 || slices.ContainsFunc(w.BSSID, func(b string) bool { return strings.EqualFold(b, n.BSSID) }):
			return ""
		case n.BSSID == "":
			why = "no_name"
		default:
			why = "other_ap"
		}
	}
	return why
}

// way is where a route leads right now.
type way struct {
	route string     // direct, block or tunnel:<name>
	link  string     // the route was link:<kind>
	net   int64      // direct, but only over this network (0: any)
	dns   netip.Addr // direct: the DNS server instead of the direct route's
}

// resolve turns a configured route into the way to take now: link:<kind>
// into direct or block, a paused tunnel into direct.
func (e *Engine) resolve(route string) way {
	r, kind := e.resolveLink(route)
	w := way{route: r, link: kind}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if kind != "" && r == RouteDirect && e.o.DialOn != nil {
		w.net = e.netID
	}
	if name, ok := strings.CutPrefix(r, tunnelPref); ok {
		if t, ok := e.paused[name]; ok {
			w.route, w.net, w.dns = RouteDirect, t.net, t.dns
		}
	}
	return w
}

// dialOut opens a direct connection; net != 0: on that network or not at all.
func (e *Engine) dialOut(ctx context.Context, net int64, network, addr string) (net.Conn, error) {
	if net != 0 {
		return e.o.DialOn(ctx, net, network, addr)
	}
	return e.o.DialDirect(ctx, network, addr)
}

func (e *Engine) isPaused(tunnel string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.paused[tunnel]
	return ok
}

// NetworkLost tells the engine at once that the device has left a network
// (its ID, as given to SetNetworkInfo) or is moving to another one; what comes
// next follows with SetNetworkInfo when it has settled. Until then paused
// tunnels are in use again and link:<kind> routes block. The network profile
// stays: the default route must not loosen because nothing is known.
func (e *Engine) NetworkLost(id int64) {
	e.mu.Lock()
	if id != e.netID || e.netLost {
		e.mu.Unlock()
		return
	}
	e.netLost = true
	e.proven = nil
	e.startPauses(true)
	e.mu.Unlock()
	e.afterPause()
	n := e.cut(e.stale)
	e.logf("network lost, %d connection(s) cut", n)
}

// startPauses begins the checks for the network of now. drop: all trust ends
// here, before anything is known about the new network. e.mu held; the caller
// cuts the stale flows afterwards.
func (e *Engine) startPauses(drop bool) {
	if e.stopPause != nil {
		e.stopPause()
		e.stopPause = nil
	}
	e.pauseGen++
	if drop {
		e.paused = nil
	}
	e.pauseState = map[string]pauseStatus{}
	if len(e.pauses) == 0 || e.pauseEnd {
		e.paused = nil
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.stopPause = cancel
	n := NetInfo{ID: e.netID, Link: e.link, SSID: e.ssid, BSSID: e.bssid}
	if e.netLost {
		n = NetInfo{}
	}
	for _, p := range e.pauses {
		why := p.fits(n)
		if why == "" && (e.o.DialOn == nil || n.ID == 0) {
			why = "unsupported"
		}
		if _, on := e.paused[p.Tunnel]; why != "" {
			delete(e.paused, p.Tunnel)
			e.pauseState[p.Tunnel] = pauseStatus{State: why}
			continue
		} else if on {
			e.pauseState[p.Tunnel] = pauseStatus{State: "paused"}
		} else {
			e.pauseState[p.Tunnel] = pauseStatus{State: "checking"}
		}
		e.pauseWG.Add(1)
		go e.checkPause(ctx, e.pauseGen, n, p)
	}
}

// checkPause checks a rule on network n until the network or the rules
// change: at once, again every pauseRecheck while it is trusted, and with
// growing gaps while it is not.
func (e *Engine) checkPause(ctx context.Context, gen int, n NetInfo, p *pauseRule) {
	defer e.pauseWG.Done()
	retry := pauseRetryMin
	for {
		st := pauseStatus{State: "paused"}
		if p.Check == checkHandshake {
			rtt, err := e.proveHome(ctx, n, p)
			st.MS = rtt.Milliseconds()
			switch {
			case errors.Is(err, errSlowProof):
				st.State = "slow"
			case err != nil:
				st.State = "no_answer"
			}
		}
		on := st.State == "paused"
		if !e.setPaused(gen, n, p, st) {
			return // another network by now
		}
		if p.Check == checkName {
			return // nothing that could change here
		}
		wait := pauseRecheck
		if on {
			retry = pauseRetryMin
		} else {
			wait = retry
			retry = min(retry*2, pauseRetryMax)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (e *Engine) proveHome(ctx context.Context, n NetInfo, p *pauseRule) (time.Duration, error) {
	if p.wg == nil {
		return 0, errNoProof
	}
	c, err := e.o.DialOn(ctx, n.ID, "udp", p.Endpoint)
	if err != nil {
		return 0, errNoProof
	}
	defer c.Close()
	defer e.nudge(p)
	var hold func() func()
	if t := e.tunnel(p.Tunnel); t != nil && t.dev != nil {
		if b, ok := t.dev.Bind().(*gateBind); ok {
			hold = b.hold
		}
	}
	return proveServer(ctx, p.wg, c, hold)
}

// nudge: the server sends to where the last valid packet came from, and that
// was the check. A running tunnel shows it the right address again.
func (e *Engine) nudge(p *pauseRule) {
	t := e.tunnel(p.Tunnel)
	if t == nil || t.dev == nil {
		return
	}
	if peer := t.dev.LookupPeer(device.NoisePublicKey(p.wg.Peers[0].PublicKey)); peer != nil {
		peer.SendKeepalive()
	}
}

// setPaused takes the result of a check; false: the network or the rules have
// changed since it began, it counts for nothing.
func (e *Engine) setPaused(gen int, n NetInfo, p *pauseRule, st pauseStatus) bool {
	e.mu.Lock()
	if gen != e.pauseGen {
		e.mu.Unlock()
		return false
	}
	on := st.State == "paused"
	_, was := e.paused[p.Tunnel]
	e.pauseState[p.Tunnel] = st
	if on {
		if e.paused == nil {
			e.paused = map[string]pauseTrust{}
		}
		e.paused[p.Tunnel] = pauseTrust{net: n.ID, dns: p.dns}
		if e.proven == nil {
			e.proven = map[string]bool{}
		}
		e.proven[p.Tunnel+"\x00"+n.BSSID] = n.BSSID != ""
	} else {
		delete(e.paused, p.Tunnel)
		delete(e.proven, p.Tunnel+"\x00"+n.BSSID)
	}
	e.mu.Unlock()
	if on != was {
		c := e.cut(e.stale)
		e.logf("tunnel %s: pause: %s, %d connection(s) cut", p.Tunnel, st.State, c)
		e.afterPause()
	}
	return true
}

// keepTrust: the device moved to another access point of the same Wi-Fi,
// without leaving it (a mesh at home). Tunnels that were already checked
// there stay paused, for the others the trust ends. e.mu held.
func (e *Engine) keepTrust(bssid string) {
	for name := range e.paused {
		if !e.proven[name+"\x00"+bssid] {
			delete(e.paused, name)
		}
	}
}

// afterPause brings tunnels back that were only asleep because of a pause.
func (e *Engine) afterPause() {
	e.mu.RLock()
	any := len(e.pauses) > 0
	e.mu.RUnlock()
	if any && !e.onDemand.Load() {
		go e.wakeAll()
	}
}

// endPauses stops the checks for good (Stop).
func (e *Engine) endPauses() {
	e.mu.Lock()
	e.pauseEnd = true
	e.startPauses(false)
	e.mu.Unlock()
	e.pauseWG.Wait()
}
