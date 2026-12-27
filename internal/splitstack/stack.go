package splitstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/Bob-Nixkoenner/the_shunt/internal/socks"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/Bob-Nixkoenner/the_shunt/internal/doh"
)

const (
	nicID      = 1
	udpIdle    = 2 * time.Minute
	dnsIdle    = 15 * time.Second // a DNS flow (one source port) ends after this
	dialTimout = 10 * time.Second
)

var errBlocked = errors.New("blocked")

// newStack terminates the TUN: every TCP connection and UDP flow the apps
// open lands in a forwarder below.
func newStack(ep stack.LinkEndpoint, e *Engine) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	// handlers and options first, then packets: the NIC starts disabled,
	// otherwise the link delivers into a half-configured stack (data race)
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	tf := tcp.NewForwarder(s, 0, 4096, e.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool { e.handleUDP(r); return true })
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	if terr := s.CreateNICWithOptions(nicID, ep, stack.NICOptions{Disabled: true}); terr != nil {
		return nil, fmt.Errorf("nic: %v", terr)
	}
	// accept packets for any destination and answer from any address
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	if terr := s.EnableNIC(nicID); terr != nil {
		return nil, fmt.Errorf("nic: %v", terr)
	}
	return s, nil
}

func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

// flow is one connection as the app sees it.
type flow struct {
	proto    int // 6 TCP, 17 UDP
	src, dst netip.AddrPort
	app      string // owner, "" = unknown
	pinned   string // route the owner was started in ("" = none, see Pinned)
	route    string
	// want is the route by the rules alone, before panic and pass. When the
	// rules of now say something else the flow is cut (stale).
	want string
	pass bool // direct only because of a pass (override): cut when it ends
	// byDefault: on the default route (no app or destination rule); cut
	// when a network profile changes that route
	byDefault bool
	// viaLink: the route was link:<kind> (resolved to direct or block when
	// the flow started); cut when the kind of network changes
	viaLink string
	// net: a direct flow that may only use this network (way.net), 0 = any;
	// homeDNS: the DNS server of a paused tunnel's flow (way.dns)
	net     int64
	homeDNS netip.Addr
	// domains: the names of the domain rule that routed the flow. The rule
	// keeps applying to it when DNS has forgotten the address meanwhile.
	domains []string
	// dnsTried: the DNS server a query to the VPN's DNS address was sent to
	dnsTried netip.Addr
	// dnsMode: the app's DNS mode when the flow started, "" = the
	// destination is no DNS (dnsmode.go)
	dnsMode string
}

func (e *Engine) newFlow(proto int, id stack.TransportEndpointID) *flow {
	f := &flow{proto: proto, src: addrPort(id.RemoteAddress, id.RemotePort), dst: addrPort(id.LocalAddress, id.LocalPort)}
	if e.o.Owner != nil {
		f.pinned, f.app = splitPinned(e.o.Owner(proto, f.src, f.dst))
	}
	now := time.Now()
	e.setDNSMode(f, now) // before the route: it decides what is a DNS query
	e.decide(f)
	f.route = e.ov.Route(f.want, now)
	f.pass = f.pass || (f.route == RouteDirect && f.want != RouteDirect)
	if f.dnsRefused() {
		f.route = RouteBlock
	}
	e.flows.Add(1)
	return f
}

// decide sets the flow's route by the rules of now (want and what goes with it).
func (e *Engine) decide(f *flow) {
	route, byDefault := e.routeFor(f, f.isDNS(e))
	if byDefault && f.app == "" && f.pinned == "" && e.o.Owner != nil && e.dropUnknown() {
		// owner unknown (lookup failed): the default could be the wrong
		// route for this app, e.g. direct for an app with a tunnel rule
		route, byDefault = RouteBlock, false
	}
	f.byDefault = byDefault
	w := e.resolve(route)
	f.want, f.viaLink, f.net, f.homeDNS = w.route, w.link, w.net, w.dns
}

// stale: the rules changed since the flow started, it would go another way
// now. Checked for running flows on every change (cut), and once more after
// track: a change while the flow was being dialled did not see it yet.
func (e *Engine) stale(f *flow) bool {
	if f.want == "" {
		return false // no rule sent it anywhere, e.g. a connection from inside a tunnel
	}
	if e.dnsStale(f) {
		return true
	}
	now := *f
	e.decide(&now)
	return now.want != f.want || now.net != f.net || now.homeDNS != f.homeDNS
}

// track registers a running flow so panic (and the end of a pass) can cut
// it; the returned func unregisters it.
func (e *Engine) track(f *flow, conns ...net.Conn) func() {
	e.actMu.Lock()
	if e.active == nil {
		e.active = map[*flow][]net.Conn{}
	}
	e.active[f] = conns
	e.actMu.Unlock()
	// panic came while this flow was still dialing: SetPanic did not see it
	// (a blocked flow has no way out; it only answers DNS with REFUSED)
	if f.route != RouteBlock && e.ov.Panicking() {
		for _, c := range conns {
			c.Close()
		}
	}
	return func() {
		e.actMu.Lock()
		delete(e.active, f)
		e.actMu.Unlock()
	}
}

// cut closes running flows that match.
func (e *Engine) cut(match func(*flow) bool) int {
	e.actMu.Lock()
	var cs []net.Conn
	n := 0
	for f, conns := range e.active {
		if match(f) {
			cs = append(cs, conns...)
			n++
		}
	}
	e.actMu.Unlock()
	for _, c := range cs {
		c.Close()
	}
	return n
}

// resolveLink turns link:<kind> into direct (the machine is connected over
// that kind of network right now) or block (it is not): the app goes out
// over that connection only, never over another one.
func (e *Engine) resolveLink(route string) (resolved, kind string) {
	k, ok := strings.CutPrefix(route, linkPref)
	if !ok {
		return route, ""
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.link == k && !e.netLost {
		return RouteDirect, k
	}
	return RouteBlock, k
}

// dropUnknown: connections without a known owner are blocked (owner_unknown "drop").
func (e *Engine) dropUnknown() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ownerDrop
}

// isDNS: a query for our DNS: to the VPN's DNS address, or to any other
// server when the app's DNS mode says so.
func (f *flow) isDNS(e *Engine) bool {
	return f.dst.Port() == 53 && (f.dst.Addr() == e.dns || f.dnsMode == DNSRedirect || f.dnsMode == DNSBlock)
}

// dial opens the outgoing side of a flow on its route. Unknown or broken
// tunnels block: nothing falls back to direct.
func (e *Engine) dial(ctx context.Context, f *flow) (net.Conn, error) {
	if f.isDNS(e) {
		return e.dialTo(ctx, f, netip.AddrPortFrom(e.dns, 53)) // whichever server the app asked
	}
	return e.dialTo(ctx, f, f.dst)
}

// dialTo is dial to another destination (the DNS retries). Queries to the
// VPN's DNS address go to the first DNS server of the route.
func (e *Engine) dialTo(ctx context.Context, f *flow, dst netip.AddrPort) (net.Conn, error) {
	if f.route == RouteBlock {
		return nil, errBlocked
	}
	toDNS := dst.Addr() == e.dns && dst.Port() == 53
	if f.route == RouteDirect {
		if toDNS {
			f.dnsTried = e.flowDNS(f)[0]
			dst = netip.AddrPortFrom(f.dnsTried, 53)
		}
		c, err := e.dialOut(ctx, f.net, map[int]string{6: "tcp", 17: "udp"}[f.proto], dst.String())
		if err != nil {
			return nil, err
		}
		return e.countWay(c, dst.Addr()), nil
	}
	name := strings.TrimPrefix(f.route, tunnelPref)
	t := e.tunnel(name)
	if t != nil && t.dormant {
		t = e.wake(name) // on demand: the first connection makes the tunnel
	}
	if t == nil || !t.reachable() {
		return nil, fmt.Errorf("tunnel %s is not up", f.route)
	}
	t.use()
	if toDNS {
		f.dnsTried = e.dnsServers(f.route)[0]
		dst = netip.AddrPortFrom(f.dnsTried, 53)
	}
	if v4, v6 := t.families(); (dst.Addr().Is4() && !v4) || (dst.Addr().Is6() && !v6) {
		return nil, fmt.Errorf("%s has no address of this IP family", f.route)
	}
	if t.isTor() && f.app != "" {
		ctx = socks.WithUser(ctx, torUser+"-"+f.app) // Tor: own circuits per app
	}
	return t.dialAP(ctx, f.proto == 6, dst)
}

func (e *Engine) handleTCP(r *tcp.ForwarderRequest) {
	f := e.newFlow(6, r.ID())
	e.observeConn(f) // OPUS-REVIEW: hot path, non-blocking send (observe.go)
	var out net.Conn
	if !f.isDNS(e) || f.route == RouteBlock { // DNS: each query finds its own way (dnstcp.go)
		ctx, cancel := context.WithTimeout(context.Background(), dialTimout)
		var err error
		out, err = e.dial(ctx, f)
		cancel()
		if err != nil {
			if errors.Is(err, errBlocked) {
				e.blocked.Add(1)
			}
			r.Complete(true) // RST: the app sees "connection refused" at once
			return
		}
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		if out != nil {
			out.Close()
		}
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	if out == nil {
		ctx, cancel := context.WithCancel(context.Background())
		st := &dnsStream{Conn: in, cancel: cancel}
		defer e.track(f, st)()
		if e.stale(f) { // changed before cut could see the flow
			st.Close()
			return
		}
		e.relayDNSTCP(ctx, f, st)
		return
	}
	defer e.track(f, in, out)()
	if e.stale(f) {
		in.Close()
		out.Close()
		return
	}
	relayTCP(in, out)
}

type closeWriter interface{ CloseWrite() error }

func relayTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// handleUDP runs on the goroutine that reads packets from the TUN (gVisor's
// UDP forwarder calls it inline, unlike the TCP one): it only creates the
// endpoint; the owner lookup (which may retry, see Owner) and the route
// follow on the flow's own goroutine.
func (e *Engine) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return
	}
	in := gonet.NewUDPConn(&wq, ep)
	go func() {
		f := e.newFlow(17, id)
		e.observeConn(f) // OPUS-REVIEW: hot path, non-blocking send (observe.go)
		ctx, cancel := context.WithTimeout(context.Background(), dialTimout)
		out, err := e.dial(ctx, f)
		cancel()
		if err != nil {
			if errors.Is(err, errBlocked) {
				e.blocked.Add(1)
			}
			if f.isDNS(e) {
				defer e.track(f, in)()
				if !e.stale(f) {
					refuseDNS(in) // answer at once instead of letting the app time out
				}
			}
			in.Close()
			return
		}
		defer e.track(f, in, out)()
		if e.stale(f) { // changed before cut could see the flow
			in.Close()
			out.Close()
			return
		}
		if f.isDNS(e) {
			e.relayDNS(f, in, out)
			return
		}
		relayUDP(in, out, udpIdle)
	}()
}

// relayUDP copies datagrams both ways until the flow is idle in both
// directions (a one-way stream, e.g. media the app only receives, stays up).
func relayUDP(in, out net.Conn, idle time.Duration) {
	var last atomic.Int64 // unix nanos of the last datagram either way
	last.Store(time.Now().UnixNano())
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < idle {
					continue // the other direction is still busy
				}
				break
			}
			last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(out, in)
	go cp(in, out)
	<-done
	in.Close()
	out.Close()
	<-done
}

// relayDNS is relayUDP for DNS queries (flow.isDNS), with the DNS
// filter: blocked names are answered NXDOMAIN right here. DNS over TCP goes
// the same way in dnstcp.go.
func (e *Engine) relayDNS(f *flow, in, out net.Conn) {
	done := make(chan struct{})
	var pending sync.Map // IDs of queries that wait for an answer (dnslist.go)
	go func() {          // answers back to the app
		buf := make([]byte, 65535)
		for {
			out.SetReadDeadline(time.Now().Add(dnsIdle))
			n, err := out.Read(buf)
			if err != nil {
				break
			}
			if n >= 2 {
				pending.Delete(binary.BigEndian.Uint16(buf))
			}
			e.observeAnswer(buf[:n]) // OPUS-REVIEW: copies into the bounded queue
			in.Write(buf[:n])
		}
		close(done)
	}()
	buf := make([]byte, 65535)
	for {
		in.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := in.Read(buf)
		if err != nil {
			break
		}
		arrived := time.Now()
		var q dns.Msg
		if q.Unpack(buf[:n]) == nil && len(q.Question) == 1 {
			if e.filterDNS(f, &q, in) {
				continue
			}
			// after the filter: a blocked name never goes out and must not
			// count as a DNS tunnel suspect (telemetry that asks again and again)
			e.observeQuery(f.app, q.Question[0].Name, q.Question[0].Qtype) // OPUS-REVIEW
			if r := e.domainRule(f.app, q.Question[0].Name); r != nil {
				go e.resolveForRule(f, r, append([]byte(nil), buf[:n]...), in)
				continue
			}
			if e.o.DNSAskers != nil && f.app != "" {
				// finding the asker may take a moment: each query on its own,
				// so the next ones on this flow do not queue up behind it
				query, name := append([]byte(nil), buf[:n]...), q.Question[0].Name
				go func() {
					if !e.resolveAsked(f, name, query, arrived, in) {
						e.forwardDNS(f, query, in, out, &pending)
					}
				}()
				continue
			}
		}
		if !e.forwardDNS(f, buf[:n], in, out, &pending) {
			break
		}
	}
	in.Close()
	out.Close()
	<-done
}

// filterDNS answers a query right here (NXDOMAIN) when its name is on the
// app's DNS filter or a known DoH endpoint; false: it may go out.
func (e *Engine) filterDNS(f *flow, q *dns.Msg, in net.Conn) bool {
	name := q.Question[0].Name
	e.mu.RLock()
	noDoH := e.blockDoH
	e.mu.RUnlock()
	if !doh.Unwanted(strings.TrimSuffix(strings.ToLower(name), "."), noDoH) {
		if e.blockedName(f.app, name) == "" {
			return false
		}
		e.dnsBlocked.Add(1)
	}
	answerRcode(in, q, dns.RcodeNameError)
	return true
}

// forwardDNS sends a query on the flow's own route (out); false if out is gone.
func (e *Engine) forwardDNS(f *flow, query []byte, in, out net.Conn, pending *sync.Map) bool {
	if _, err := out.Write(query); err != nil {
		return false
	}
	e.touch(f.route)
	if f.dnsTried.IsValid() && f.route != RouteBlock && len(e.flowDNS(f)) > 1 {
		e.watchDNS(f, append([]byte(nil), query...), f.dnsTried, in, pending)
	}
	return true
}

// resolveForRule sends one query for a domain rule's name over the rule's
// route, remembers the addresses for the rule and answers the app.
func (e *Engine) resolveForRule(f *flow, r *rule, query []byte, in net.Conn) {
	e.resolveOn(f, r.route, query, in, func(resp *dns.Msg) bool {
		changed := capAnswerTTL(resp, domClientTTL)
		e.domains.add(r.key, resp, time.Now())
		return changed
	})
}

// routeDNSWait is how long resolveOn waits for the answer.
var routeDNSWait = 5 * time.Second

// askedRoute picks the route for a query that a resolver sent on behalf of
// other programs (Options.DNSAskers): the route of the program that asked,
// when that is a tunnel or block other than the flow's own. So the names of
// a Tor app go through Tor and those of an app whose tunnel is down go
// nowhere, instead of out on the default route. A domain rule for the
// asking program comes first (rule != nil then, any route: the user named
// the domain). Programs on the direct route otherwise keep the flow's
// route: their names never go out in the clear because of this.
func (e *Engine) askedRoute(f *flow, name string, arrived time.Time) (route string, r *rule, ok bool) {
	if e.o.DNSAskers == nil || f.app == "" {
		return "", nil, false
	}
	for _, id := range e.o.DNSAskers(f.app, name, arrived) {
		pinned, app := splitPinned(id)
		if app == f.app && pinned == f.pinned {
			continue
		}
		dr := e.domainRule(app, name)
		rt := ""
		if dr != nil {
			rt = dr.route
		} else {
			rt, _ = e.routeFor(&flow{app: app, pinned: pinned, proto: 17, dst: f.dst}, true)
		}
		rt = e.resolve(rt).route
		rt = e.ov.Route(rt, time.Now())
		switch {
		case rt == f.route:
		case dr != nil:
			return rt, dr, true
		case rt == RouteBlock || strings.HasPrefix(rt, tunnelPref):
			return rt, nil, true
		}
	}
	return "", nil, false
}

// resolveAsked answers a query on the route of the program it was sent for
// (askedRoute); false: that is the flow's own route.
func (e *Engine) resolveAsked(f *flow, name string, query []byte, arrived time.Time, in net.Conn) bool {
	route, r, ok := e.askedRoute(f, name, arrived)
	switch {
	case !ok:
		return false
	case r != nil:
		e.resolveForRule(f, r, query, in)
	default:
		e.resolveOn(f, route, query, in, nil)
	}
	return true
}

// resolveOn sends one query over route and answers the app (answered, if
// not nil, sees the answer first). A route that cannot be reached answers
// SERVFAIL, block REFUSED: the name must not leak out on the app's own route.
// answered may change the answer and returns true then: the app gets the
// changed answer.
func (e *Engine) resolveOn(f *flow, route string, query []byte, in net.Conn, answered func(*dns.Msg) bool) {
	w := e.resolve(route)
	var q dns.Msg
	q.Unpack(query)
	fail := func(rcode int) { answerRcode(in, &q, rcode) }
	rf := &flow{proto: f.proto, src: f.src, dst: f.dst, app: f.app, pinned: f.pinned, route: e.ov.Route(w.route, time.Now()), net: w.net, homeDNS: w.dns}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimout)
	out, err := e.dialDNS(ctx, rf, e.dns)
	cancel()
	if err != nil {
		if errors.Is(err, errBlocked) {
			fail(dns.RcodeRefused)
			return
		}
		fail(dns.RcodeServerFailure)
		return
	}
	defer out.Close()
	out.SetDeadline(time.Now().Add(routeDNSWait))
	if _, err := out.Write(query); err != nil {
		fail(dns.RcodeServerFailure)
		return
	}
	buf := make([]byte, 65535)
	for {
		n, err := out.Read(buf)
		if err != nil {
			fail(dns.RcodeServerFailure)
			return
		}
		var resp dns.Msg
		if resp.Unpack(buf[:n]) != nil || resp.Id != q.Id {
			continue
		}
		ans := buf[:n]
		if answered != nil && answered(&resp) {
			b, err := resp.Pack()
			if err != nil {
				fail(dns.RcodeServerFailure)
				return
			}
			ans = b
		}
		e.observeAnswer(ans) // OPUS-REVIEW
		in.Write(ans)
		return
	}
}

// refuseDNS answers every query on a DNS flow that may not go anywhere
// (route block, tunnel down) with REFUSED until the flow is idle.
func refuseDNS(in net.Conn) {
	buf := make([]byte, 65535)
	for {
		in.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := in.Read(buf)
		if err != nil {
			return
		}
		var q dns.Msg
		if q.Unpack(buf[:n]) != nil || q.Response {
			continue
		}
		answerRcode(in, &q, dns.RcodeRefused)
	}
}
