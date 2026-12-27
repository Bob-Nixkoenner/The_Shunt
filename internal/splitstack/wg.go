package splitstack

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/Bob-Nixkoenner/the_shunt/internal/ovpndroid"
	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// wgTunnel is one tunnel with its own userspace netstack: WireGuard
// (wireguard-go) or OpenVPN (ovpn* fields, see ovpn.go). Use the methods
// netw, dnsAddr, families and up rather than the WireGuard fields.
type wgTunnel struct {
	name string
	err  string // why it is not up
	dev  *device.Device
	net  *netstack.Net
	// viaName: the WireGuard tunnel this one runs through ("" = direct)
	viaName string
	dns     netip.Addr   // DNS server reached through this tunnel
	dnsAll  []netip.Addr // all DNS servers of the file
	v4      bool
	v6      bool
	conf    *wgconf.Config // for re-resolving endpoints
	gate    *gateBind      // its socket, if it can be held for a proof (pause.go)
	mon     health.Monitor

	// On demand (ondemand.go): lazy tunnels may sleep; a dormant one is only
	// the stand-in (name and file) of a sleeping tunnel.
	lazy     bool
	dormant  bool
	lazyConf string
	disguise bool         // tunnelConf.Disguise, for waking it
	lastUse  atomic.Int64 // unix nanos of the last connection wanted

	// OpenVPN
	ovpnMu      sync.Mutex
	ovpn        *ovpndroid.Tunnel // the running openvpn, replaced on restart
	ovpnConf    tunnelConf
	ovpnClean   string // the checked .ovpn text
	ovpnStarted time.Time
	mtu         int
	via         *viaRelay // multi-hop relays (tunnelConf.Via), nil = direct

	// Tailscale/Headscale (tailscale.go): tsnet instead of a netstack
	tsType bool // the tunnel is a Tailscale one (ts may be nil: failed to start)
	ts     *tsTunnel

	// Tor (tor.go): SOCKS5 to a Tor client
	torType bool
	tor     *torTunnel

	stopInbound func()        // closes the inbound listeners (inbound.go)
	inboundNet  *netstack.Net // OpenVPN: the network they are in
}

func (t *wgTunnel) isOVPN() bool { return t.ovpnConf.Type == typeOpenVPN }
func (t *wgTunnel) isTS() bool   { return t.tsType }
func (t *wgTunnel) isTor() bool  { return t.torType }

// reachable: connections can be tried through the tunnel (it may still be
// without a connection); false = its apps are blocked.
func (t *wgTunnel) reachable() bool {
	if t.isTor() {
		return t.tor != nil
	}
	if t.isTS() {
		return t.ts != nil
	}
	return t.netw() != nil
}

// dialAP opens a TCP or UDP connection to ap through the tunnel.
func (t *wgTunnel) dialAP(ctx context.Context, tcp bool, ap netip.AddrPort) (net.Conn, error) {
	if t.isTor() {
		if t.tor == nil {
			return nil, errors.New("tunnel not connected")
		}
		return t.tor.dial(ctx, tcp, ap)
	}
	if t.isTS() {
		if t.ts == nil {
			return nil, errors.New("tunnel not connected")
		}
		return t.ts.dial(ctx, map[bool]string{true: "tcp", false: "udp"}[tcp], ap)
	}
	n := t.netw()
	if n == nil {
		return nil, errors.New("tunnel not connected")
	}
	if tcp {
		return n.DialContextTCPAddrPort(ctx, ap)
	}
	return n.DialUDPAddrPort(netip.AddrPort{}, ap)
}

// up: the tunnel exists (WireGuard device made, openvpn started); it may
// still have no connection.
func (t *wgTunnel) up() bool {
	if t.isTor() {
		return t.tor != nil
	}
	if t.isOVPN() {
		return t.ovpnTunnel() != nil
	}
	if t.isTS() {
		return t.ts != nil
	}
	return t.dev != nil
}

// netw is the network to dial through; nil while the tunnel cannot carry
// anything (then its apps are blocked).
func (t *wgTunnel) netw() *netstack.Net {
	if t.isOVPN() {
		if ot := t.ovpnTunnel(); ot != nil {
			return ot.Net()
		}
		return nil
	}
	return t.net
}

// dnsAddr is the DNS server reached through the tunnel.
func (t *wgTunnel) dnsAddr() netip.Addr {
	if t.isTor() {
		return torDNS
	}
	if t.isTS() {
		return tsDNS
	}
	if t.isOVPN() {
		if ot := t.ovpnTunnel(); ot != nil {
			return ovpnDNS(ot)
		}
		return netip.MustParseAddr("1.1.1.1")
	}
	return t.dns
}

// families: whether the tunnel has an IPv4 / IPv6 address.
func (t *wgTunnel) families() (v4, v6 bool) {
	if t.isTor() {
		return true, false
	}
	if t.isTS() {
		return true, false // IPv4 only, like the Linux driver
	}
	if t.isOVPN() {
		if ot := t.ovpnTunnel(); ot != nil {
			for _, a := range ot.Addrs() {
				v4, v6 = v4 || a.Is4(), v6 || a.Is6()
			}
		}
		return v4, v6
	}
	return t.v4, t.v6
}

func parseWG(conf string) (*wgconf.Config, error) {
	return wgconf.Parse(strings.NewReader(conf))
}

// resolver asks the DNS server of the direct route, on the direct route;
// Go's default resolver finds no /etc/resolv.conf on Android.
func (e *Engine) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return e.o.DialDirect(ctx, network, netip.AddrPortFrom(e.directDNS(), 53).String())
	}}
}

func newWGTunnel(ctx context.Context, name, conf string, r *net.Resolver, bind conn.Bind, bindUp func(conn.Bind) error, mtu int, wrap wrapBind) (*wgTunnel, error) {
	c, err := parseWG(conf)
	if err != nil {
		return nil, err
	}
	if len(c.Peers) == 0 || len(c.Addresses) == 0 {
		return nil, errors.New("needs an Address and a [Peer]")
	}
	if c.MTU > 0 && c.MTU < mtu {
		mtu = c.MTU
	}
	t := &wgTunnel{name: name, dns: netip.MustParseAddr("1.1.1.1")}
	for _, d := range c.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			if len(t.dnsAll) == 0 {
				t.dns = a
			}
			t.dnsAll = append(t.dnsAll, a)
		}
	}
	var addrs []netip.Addr
	for _, a := range c.Addresses {
		addrs = append(addrs, a.Addr())
		t.v4 = t.v4 || a.Addr().Is4()
		t.v6 = t.v6 || a.Addr().Is6()
	}
	uapi, err := uapiConfig(ctx, c, r)
	if err != nil {
		return nil, err
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, []netip.Addr{t.dns}, mtu)
	if err != nil {
		return nil, err
	}
	t.gate, _ = bind.(*gateBind)
	if wrap != nil {
		bind = wrap(bind, c, mtu)
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	dev := device.NewDevice(tdev, bind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	if bindUp != nil {
		if err := bindUp(bind); err != nil {
			dev.Close()
			return nil, err
		}
	}
	t.dev, t.net, t.conf = dev, tnet, c
	return t, nil
}

// uapiConfig turns a wg-quick file into wireguard-go's UAPI text, with
// endpoint names resolved.
func uapiConfig(ctx context.Context, c *wgconf.Config, r *net.Resolver) (string, error) {
	var b strings.Builder
	kv := func(k, v string) { fmt.Fprintf(&b, "%s=%s\n", k, v) }
	kv("private_key", hex.EncodeToString(c.PrivateKey[:]))
	kv("replace_peers", "true")
	for _, p := range c.Peers {
		kv("public_key", hex.EncodeToString(p.PublicKey[:]))
		if !p.PresharedKey.IsZero() {
			kv("preshared_key", hex.EncodeToString(p.PresharedKey[:]))
		}
		if p.Endpoint != "" {
			ep, err := resolveEndpoint(ctx, p.Endpoint, r)
			if err != nil {
				return "", err
			}
			kv("endpoint", ep.String())
		}
		if p.PersistentKeepalive > 0 {
			kv("persistent_keepalive_interval", strconv.Itoa(p.PersistentKeepalive))
		}
		kv("replace_allowed_ips", "true")
		for _, a := range p.AllowedIPs {
			kv("allowed_ip", a.String())
		}
	}
	return b.String(), nil
}

func resolveEndpoint(ctx context.Context, ep string, r *net.Resolver) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return ap, nil
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: %w", ep, err)
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: bad port", ep)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: cannot resolve: %v", ep, err)
	}
	ip := ips[0]
	for _, a := range ips { // IPv4 first: mobile networks often lack IPv6 to the server
		if a.Is4() {
			ip = a
			break
		}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(pn)), nil
}

func (t *wgTunnel) close() {
	if ot := t.ovpnTunnel(); ot != nil {
		ot.Close() // first: until it ended it may open inbound listeners
	}
	if t.stopInbound != nil {
		t.stopInbound()
	}
	if t.tor != nil {
		t.tor.close()
	}
	if t.ts != nil {
		t.ts.close()
	}
	if t.via != nil {
		t.via.Close()
	}
	if t.dev != nil {
		t.dev.Close()
	}
}

func (t *wgTunnel) status() (st tunnelStatus) {
	if t.isTor() {
		if t.tor == nil {
			return tunnelStatus{Name: t.name, Type: typeTor, Error: t.err, Health: health.Report{State: health.Down, HandshakeAge: -1}}
		}
		st = t.tor.status(t.name)
		if t.err != "" {
			st.Error = t.err
		}
		return st
	}
	if t.dormant {
		return t.dormantStatus()
	}
	if t.isOVPN() {
		return t.ovpnStatus()
	}
	if t.isTS() {
		return t.tsStatus()
	}
	st = tunnelStatus{Name: t.name, Type: typeWireGuard, Up: t.dev != nil, Error: t.err, Via: t.viaName}
	if t.dev == nil {
		st.Health = health.Report{State: health.Down, HandshakeAge: -1}
		return st
	}
	defer func() { st.Health = t.mon.Report(time.Now()) }()
	s, err := t.dev.IpcGet()
	if err != nil {
		return st
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			st.Handshake = max(st.Handshake, n)
		case "rx_bytes":
			st.RX += n
		case "tx_bytes":
			st.TX += n
		}
	}
	return st
}

// healthLoop watches the tunnels (internal/health): counters every round,
// a DNS probe through tunnels in use, and a reconnect (endpoint names
// resolved again, socket re-opened) when one is down. The first round runs
// at once and probes every tunnel, so the UI shows state and latency right
// after the start instead of one interval later.
func (e *Engine) healthLoop(ctx context.Context, every time.Duration) {
	defer close(e.healthDone)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
		e.book.ObserveDNS(e.dnsBlocked.Load(), time.Now())
		e.observeWays(time.Now())
		e.sleepIdle(time.Now())
		for _, t := range e.allTunnels() {
			if !t.up() {
				continue
			}
			now := time.Now()
			if t.isOVPN() {
				e.ovpnRestart(t, now)
			}
			st := t.status()
			var hs time.Time
			if st.Handshake > 0 {
				hs = time.Unix(st.Handshake, 0)
			}
			t.mon.Observe(hs, st.RX, st.TX, now)
			e.book.Observe(t.name, st.RX, st.TX, now)
			if first || t.mon.Active(now) {
				pctx, cancel := context.WithTimeout(ctx, min(5*time.Second, every))
				t.mon.Probed(e.probeDNS(pctx, t))
				cancel()
				if first && st.Handshake == 0 && !t.isOVPN() && !t.isTS() && !t.isTor() { // the probe made the first handshake: count it now
					if st2 := t.status(); st2.Handshake > 0 {
						t.mon.Observe(time.Unix(st2.Handshake, 0), st2.RX, st2.TX, time.Now())
						e.book.Observe(t.name, st2.RX, st2.TX, time.Now())
					}
				}
			}
			if t.dev != nil {
				pctx, cancel := context.WithTimeout(ctx, min(5*time.Second, every))
				e.noteNetwork(pctx, t, time.Now())
				cancel()
			}
			if t.mon.ShouldReconnect(time.Now()) {
				e.logf("tunnel %s: no answers, reconnecting", t.name)
				if err := e.reconnect(t); err != nil {
					e.logf("tunnel %s: reconnect: %v", t.name, err)
				}
			}
		}
	}
}

func (t *wgTunnel) dialUDP(_ context.Context, _, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	return t.dialAP(context.Background(), false, ap)
}

// reconnect resolves the endpoints again (DDNS) and re-opens the socket.
func (e *Engine) reconnect(t *wgTunnel) error {
	if t.isTS() || t.isTor() {
		return nil // tsnet keeps its own connections alive
	}
	if t.isOVPN() {
		if ot := t.ovpnTunnel(); ot != nil {
			ot.Reconnect()
		}
		return nil
	}
	var b strings.Builder
	for _, p := range t.conf.Peers {
		if p.Endpoint == "" {
			continue
		}
		ep, err := resolveEndpoint(context.Background(), p.Endpoint, e.resolver())
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\n", hex.EncodeToString(p.PublicKey[:]), ep)
	}
	if b.Len() > 0 {
		if err := t.dev.IpcSet(b.String()); err != nil {
			return err
		}
	}
	if err := t.dev.BindUpdate(); err != nil {
		return err
	}
	return e.bindUp(t)
}

// bindUp hands a tunnel's freshly opened sockets to Options.BindUp (Windows:
// pin them to the physical interface). A multi-hop tunnel (viaName) has no
// sockets of its own, its Bind lives in the carrier's netstack: nothing to
// pin, and BindUp would refuse it ("cannot be pinned to an interface").
func (e *Engine) bindUp(t *wgTunnel) error {
	if e.o.BindUp == nil || t.viaName != "" {
		return nil
	}
	return e.o.BindUp(t.dev.Bind())
}

// tsStatus: a Tailscale tunnel is "up" once it is on the tailnet (and, with
// an exit node, the exit node is online).
func (t *wgTunnel) tsStatus() (st tunnelStatus) {
	st = tunnelStatus{Name: t.name, Type: typeTailscale, Error: t.err}
	if t.ts == nil {
		st.Health = health.Report{State: health.Down, HandshakeAge: -1}
		return st
	}
	defer func() { st.Health = t.mon.Report(time.Now()) }()
	up, rx, tx, hs, err := t.ts.status()
	st.RX, st.TX = rx, tx
	if err != "" {
		st.Error = err
	}
	st.Up = up
	if up && !hs.IsZero() {
		st.Handshake = hs.Unix()
	}
	return st
}
