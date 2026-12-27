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

// A tunnel that is not needed at home (the tunnel into the home network)
// pauses there: whatever is routed to it (app routes, the default route,
// destination rules) goes direct, and it may fall asleep.
//
//   - Only the routes change. A tunnel that carries others (via) or accepts
//     ports from inside (inbound) keeps running, the tunnels in it with it.
//   - What counts is one thing: the tunnel's own server answers a WireGuard
//     handshake at its address in the home network, on this very Wi-Fi
//     (wgproof.go). Names of networks count for nothing, anybody can copy them.
//   - Everything else means "not at home": the tunnel is used, Status says why.
//
// Any Wi-Fi could be the home one, so each is asked, but sparingly: only a
// Wi-Fi whose own networks (NetInfo.Routes) contain the server's address, only
// a few times after a change (pauseRetries), then not again until the next
// one. While the tunnel is paused the server is asked every pauseRecheck. In
// panic nobody is asked and nothing is paused; afterwards it starts afresh.
//
// Nothing goes direct in another network, not even for a moment: a direct
// connection because of a pause is made on a socket that is bound to the
// trusted network (Options.DialOn) and dies with it, whenever the platform
// gets around to telling us. A new network starts without trust, and the
// check runs while the tunnel is already in use again.

type pauseConf struct {
	Tunnel string `json:"tunnel"`
	// Endpoint: where the tunnel's server is reached inside the home network
	// ("192.168.178.2:51820"). Private addresses only: a public one answers
	// from everywhere.
	Endpoint string `json:"endpoint"`
	// DNS: the server that answers while the tunnel is paused (the home
	// network's Pi-hole); "" = the one of the direct route.
	DNS string `json:"dns,omitempty"`
}

type pauseRule struct {
	pauseConf
	ep  netip.Addr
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
	SSID       string // name of the Wi-Fi (or what the platform uses for it), "" = unknown; for the profiles only
	GatewayMAC string // of the default gateway, "" = unknown
	// Routes: the networks reached here without the default route. A server
	// outside of them is not asked for a proof.
	Routes []netip.Prefix
	// Key: anything that changes with the network's addresses. Another key is
	// another network: nothing is trusted there before a new proof.
	Key string
}

// sameNet: the device has not moved. The name does not count: it may only
// become known later.
func (n NetInfo) sameNet(o NetInfo) bool {
	return n.ID == o.ID && n.Link == o.Link && n.Key == o.Key && slices.Equal(n.Routes, o.Routes)
}

// pauseTrust: the tunnel is paused on network net.
type pauseTrust struct {
	net int64
	dns netip.Addr
}

// States of a pause rule.
const (
	pausePaused      = "paused"
	pauseElsewhere   = "elsewhere"    // not on a Wi-Fi
	pauseOtherNet    = "other_net"    // the server's address is not in this Wi-Fi's networks: not asked
	pauseChecking    = "checking"     // asked, the tunnel is in use meanwhile
	pauseNoAnswer    = "no_answer"    // also: somebody without the server's key answered
	pauseSlow        = "slow"         // MS: the best time
	pausePanic       = "panic"        // not asked
	pauseUnsupported = "unsupported"  // the platform cannot bind a socket to a network
	pauseBadEndpoint = "bad_endpoint" // CheckHome only
)

// pauseStatus is what the UI shows for a tunnel with a pause rule.
type pauseStatus struct {
	State string `json:"state"`
	MS    int64  `json:"ms,omitempty"` // time of the server's answer
}

// Vars for the tests.
var (
	// pauseRecheck: another access point can take over unnoticed (the phone
	// does not tell while the app is closed), so a paused tunnel is checked
	// again and again.
	pauseRecheck = time.Minute
	// pauseRetries: the gaps before the next tries where the server did not
	// answer, then no more until the network changes. A Wi-Fi that has just
	// come up can lose the first packets; much later nothing gets better.
	pauseRetries = []time.Duration{5 * time.Second, 20 * time.Second}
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
		if t.Type != typeWireGuard {
			return nil, bad("only WireGuard tunnels can pause: only their server can prove who it is")
		}
		ep, err := homeEndpoint(pc.Endpoint)
		if err != nil {
			return nil, bad("%v", err)
		}
		p := &pauseRule{pauseConf: pc, ep: ep, raw: t.Conf}
		if pc.DNS != "" {
			if p.dns, err = netip.ParseAddr(pc.DNS); err != nil {
				return nil, bad("dns: %v", err)
			}
		}
		// a broken file shows as the tunnel's error; here it only means: no proof
		p.wg, _ = parseWG(t.Conf)
		out = append(out, p)
	}
	return out, nil
}

// homeEndpoint checks the address of a server in the home network.
func homeEndpoint(s string) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("endpoint: %v", err)
	}
	a := ap.Addr().Unmap()
	if !a.IsPrivate() || ap.Port() == 0 {
		return a, fmt.Errorf("endpoint %s: needs an address of the home network (192.168.x.x, 10.x.x.x, 172.16-31.x.x, fd…) and a port", s)
	}
	return a, nil
}

func samePauses(a, b []*pauseRule) bool {
	return slices.EqualFunc(a, b, func(x, y *pauseRule) bool { return x.raw == y.raw && x.pauseConf == y.pauseConf })
}

// notHere: why the server at ep cannot be asked on network n ("" = it can).
func (e *Engine) notHere(n NetInfo, ep netip.Addr) string {
	switch {
	case e.ov.Panicking():
		return pausePanic
	case n.Link != "wifi":
		return pauseElsewhere
	case e.o.DialOn == nil || n.ID == 0:
		return pauseUnsupported
	case !slices.ContainsFunc(n.Routes, func(r netip.Prefix) bool { return r.Contains(ep) }):
		return pauseOtherNet
	}
	return ""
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
		w.net = e.net.ID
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
	if id != e.net.ID || e.netLost {
		e.mu.Unlock()
		return
	}
	e.netLost = true
	e.startPauses(true)
	e.mu.Unlock()
	e.afterPause()
	n := e.cut(e.stale)
	e.logf("network lost, %d connection(s) cut", n)
}

// netNow is the network the checks run on. e.mu held.
func (e *Engine) netNow() NetInfo {
	if e.netLost {
		return NetInfo{}
	}
	return e.net
}

// startPauses begins the checks for the network of now. drop: all trust ends
// here, before anything is known about the new network. e.mu held; the caller
// cuts the stale flows afterwards.
func (e *Engine) startPauses(drop bool) {
	if e.stopPause != nil {
		e.stopPause()
	}
	e.pauseCtx, e.stopPause = context.WithCancel(context.Background())
	e.pauseGen++
	e.pauseState = map[string]pauseStatus{}
	e.pausePanic = e.ov.Panicking()
	if drop || e.pauseEnd || e.pausePanic {
		e.paused = nil
	}
	if e.pauseEnd {
		e.stopPause()
		return
	}
	n := e.netNow()
	for name := range e.paused {
		if !slices.ContainsFunc(e.pauses, func(p *pauseRule) bool { return p.Tunnel == name }) {
			delete(e.paused, name)
		}
	}
	for _, p := range e.pauses {
		if why := e.notHere(n, p.ep); why != "" {
			delete(e.paused, p.Tunnel)
			e.pauseState[p.Tunnel] = pauseStatus{State: why}
			continue
		}
		if _, on := e.paused[p.Tunnel]; on {
			e.pauseState[p.Tunnel] = pauseStatus{State: pausePaused}
		} else {
			e.pauseState[p.Tunnel] = pauseStatus{State: pauseChecking}
		}
		e.pauseWG.Add(1)
		go e.checkPause(e.pauseCtx, e.pauseGen, n, p)
	}
}

// panicChanged: panic ends every pause and every check at once; when it is
// lifted a pause needs a new proof. Whoever comes last sees the final state.
func (e *Engine) panicChanged() {
	e.mu.Lock()
	if e.pausePanic != e.ov.Panicking() {
		e.startPauses(true)
	}
	e.mu.Unlock()
}

// checkPause checks a rule on network n until the network or the rules
// change, or the server has not answered often enough.
func (e *Engine) checkPause(ctx context.Context, gen int, n NetInfo, p *pauseRule) {
	defer e.pauseWG.Done()
	failed := 0
	for {
		st := e.askHome(ctx, n, p)
		if !e.setPaused(gen, n, p, st) {
			return // another network by now
		}
		wait := pauseRecheck
		if st.State == pausePaused {
			failed = 0
		} else {
			if failed == len(pauseRetries) {
				return
			}
			wait = pauseRetries[failed]
			failed++
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// askHome asks the rule's server for a proof on network n, one server at a time.
func (e *Engine) askHome(ctx context.Context, n NetInfo, p *pauseRule) pauseStatus {
	e.proofMu.Lock()
	defer e.proofMu.Unlock()
	if p.wg == nil || ctx.Err() != nil || e.ov.Panicking() {
		return pauseStatus{State: pauseNoAnswer}
	}
	c, err := e.o.DialOn(ctx, n.ID, "udp", p.Endpoint)
	if err != nil {
		return pauseStatus{State: pauseNoAnswer}
	}
	defer c.Close()
	defer e.nudge(p)
	var hold func() func()
	if t := e.tunnel(p.Tunnel); t != nil && t.gate != nil {
		hold = t.gate.hold
	}
	rtt, err := proveServer(ctx, p.wg, c, hold)
	st := pauseStatus{State: pausePaused, MS: rtt.Milliseconds()}
	if errors.Is(err, errSlowProof) {
		st.State = pauseSlow
	} else if err != nil {
		st.State = pauseNoAnswer
	}
	return st
}

// CheckHome asks the server of a WireGuard file once, now ("Test now"), and
// says what a pause rule with this endpoint would do on this network. A rule
// that is already in force is checked again with it.
func (e *Engine) CheckHome(tunnel, conf, endpoint string) (state string, ms int64) {
	ep, err := homeEndpoint(endpoint)
	if err != nil {
		return pauseBadEndpoint, 0
	}
	p := &pauseRule{pauseConf: pauseConf{Tunnel: tunnel, Endpoint: endpoint}, ep: ep}
	p.wg, _ = parseWG(conf)
	e.mu.Lock()
	n, ctx, gen := e.netNow(), e.pauseCtx, e.pauseGen
	if why := e.notHere(n, ep); why != "" || e.pauseEnd {
		e.mu.Unlock()
		return why, 0
	}
	e.pauseWG.Add(1)
	e.mu.Unlock()
	defer e.pauseWG.Done()
	st := e.askHome(ctx, n, p)
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.pauseGen { // moved meanwhile: the answer says nothing about here
		return pauseChecking, 0
	}
	if slices.ContainsFunc(e.pauses, func(r *pauseRule) bool { return r.Tunnel == tunnel && r.Endpoint == endpoint }) {
		e.startPauses(false)
	}
	return st.State, st.MS
}

// nudge: the server sends to where the last valid packet came from, and that
// was the check. A running tunnel shows it the right address again.
func (e *Engine) nudge(p *pauseRule) {
	t := e.tunnel(p.Tunnel)
	if t == nil || t.dev == nil || e.ov.Panicking() {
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
	if gen != e.pauseGen || e.ov.Panicking() {
		e.mu.Unlock()
		return false
	}
	on := st.State == pausePaused
	_, was := e.paused[p.Tunnel]
	e.pauseState[p.Tunnel] = st
	if on {
		if e.paused == nil {
			e.paused = map[string]pauseTrust{}
		}
		e.paused[p.Tunnel] = pauseTrust{net: n.ID, dns: p.dns}
	} else {
		delete(e.paused, p.Tunnel)
	}
	e.mu.Unlock()
	if on != was {
		c := e.cut(e.stale)
		e.logf("tunnel %s: pause: %s, %d connection(s) cut", p.Tunnel, st.State, c)
		e.afterPause()
	}
	return true
}

// afterPause brings tunnels back that were only asleep because of a pause.
func (e *Engine) afterPause() {
	e.mu.RLock()
	any := len(e.pauses) > 0
	e.mu.RUnlock()
	if any && !e.ov.Panicking() && !e.onDemand.Load() {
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
