package splitstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
)

// Inbound: connections that arrive through a tunnel are normally refused,
// because the tunnel address lives only in the tunnel's own userspace network
// and nothing listens there. A tunnel can name ports ("tcp/1716", "udp/1716")
// that are accepted there and handed on to the same port on the device's
// loopback, where the app listens. Optionally only from some source addresses.

const (
	inboundMaxPerSource = 16               // simultaneous TCP connections per source
	inboundUDPIdle      = 60 * time.Second // a UDP session ends after this much silence
	inboundMaxRange     = 64               // ports in one "tcp/FIRST-LAST"
)

type inboundPort struct {
	tcp  bool
	port uint16
}

func parseInboundPorts(list []string) ([]inboundPort, error) {
	var out []inboundPort
	for _, s := range list {
		proto, p, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
		lo, hi, isRange := strings.Cut(p, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if !ok || (proto != "tcp" && proto != "udp") || err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("inbound %q: use tcp/PORT, udp/PORT or tcp/FIRST-LAST", s)
		}
		if b-a >= inboundMaxRange {
			return nil, fmt.Errorf("inbound %q: at most %d ports in a range", s, inboundMaxRange)
		}
		for n := a; n <= b; n++ {
			out = append(out, inboundPort{proto == "tcp", uint16(n)})
		}
	}
	return out, nil
}

func parseInboundFrom(list []string) (map[netip.Addr]bool, error) {
	if len(list) == 0 {
		return nil, nil
	}
	m := map[netip.Addr]bool{}
	for _, s := range list {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("inbound_from %q: not an address", s)
		}
		m[a.Unmap()] = true
	}
	return m, nil
}

// inboundHost is where accepted connections go; a variable for tests.
var inboundHost = "127.0.0.1"

// startInbound opens the listeners in the network n of a tunnel, on its own
// addresses there. It returns a stop function, nil if nothing is configured
// or the tunnel has no network.
func (e *Engine) startInbound(n *netstack.Net, addrs []netip.Addr, tc tunnelConf) func() {
	if len(tc.Inbound) == 0 {
		return nil
	}
	ports, err := parseInboundPorts(tc.Inbound)
	if err != nil {
		e.logf("tunnel %s: %v", tc.Name, err)
		return nil
	}
	from, err := parseInboundFrom(tc.InboundFrom)
	if err != nil {
		e.logf("tunnel %s: %v", tc.Name, err)
		return nil
	}
	if n == nil {
		return nil
	}
	if len(addrs) == 0 {
		e.logf("tunnel %s: inbound: no tunnel address known", tc.Name)
		return nil
	}
	var closers []func()
	for _, p := range ports {
		for _, a := range addrs { // the netstack does not take a wildcard: one listener per address
			ap := netip.AddrPortFrom(a, p.port)
			if p.tcp {
				l, err := n.ListenTCPAddrPort(ap)
				if err != nil {
					e.logf("tunnel %s: inbound tcp/%d: %v", tc.Name, p.port, err)
					continue
				}
				closers = append(closers, func() { l.Close() })
				go e.inboundTCP(tc.Name, l, p.port, from)
			} else {
				c, err := n.ListenUDPAddrPort(ap)
				if err != nil {
					e.logf("tunnel %s: inbound udp/%d: %v", tc.Name, p.port, err)
					continue
				}
				closers = append(closers, func() { c.Close() })
				go e.inboundUDP(tc.Name, c, p.port, from)
			}
			e.logf("tunnel %s: inbound %s/%d open on %s", tc.Name, map[bool]string{true: "tcp", false: "udp"}[p.tcp], p.port, a)
		}
	}
	return func() {
		for _, c := range closers {
			c()
		}
	}
}

// ovpnInbound (ovpndroid.Options.Up) opens the listeners of an OpenVPN
// tunnel: its network exists only once openvpn has connected, and is another
// one when the server hands out other addresses or openvpn was restarted.
// The calls of one openvpn come one after the other, and the next openvpn
// starts only after the last has ended (as does close).
func (e *Engine) ovpnInbound(t *wgTunnel, n *netstack.Net, addrs []netip.Addr) {
	if n == t.inboundNet {
		return // still open
	}
	if t.stopInbound != nil {
		t.stopInbound()
	}
	t.inboundNet, t.stopInbound = n, e.startInbound(n, addrs, t.ovpnConf)
}

// confAddrs: the addresses of this device inside a WireGuard tunnel.
func confAddrs(c *wgconf.Config) (out []netip.Addr) {
	if c != nil {
		for _, p := range c.Addresses {
			out = append(out, p.Addr())
		}
	}
	return out
}

func srcAddr(a net.Addr) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func (e *Engine) inboundTCP(name string, l net.Listener, port uint16, from map[netip.Addr]bool) {
	var mu sync.Mutex
	active := map[netip.Addr]int{}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		src, ok := srcAddr(c.RemoteAddr())
		if !ok || (from != nil && !from[src]) || e.ov.Panicking() {
			c.Close()
			continue
		}
		mu.Lock()
		if active[src] >= inboundMaxPerSource {
			mu.Unlock()
			c.Close()
			continue
		}
		active[src]++
		mu.Unlock()
		go func() {
			defer func() { mu.Lock(); active[src]--; mu.Unlock() }()
			d := net.Dialer{Timeout: 5 * time.Second}
			out, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(inboundHost, strconv.Itoa(int(port))))
			if err != nil {
				c.Close()
				return
			}
			defer e.track(&flow{proto: 6}, c, out)() // so panic cuts it
			relayTCP(c, out)
		}()
	}
}

func (e *Engine) inboundUDP(name string, c net.PacketConn, port uint16, from map[netip.Addr]bool) {
	type sess struct {
		out  net.Conn
		last time.Time
	}
	var mu sync.Mutex
	sessions := map[string]*sess{}
	done := make(chan struct{})
	defer close(done)
	go func() { // end quiet sessions
		tick := time.NewTicker(inboundUDPIdle / 4)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			mu.Lock()
			for k, s := range sessions {
				if time.Since(s.last) > inboundUDPIdle {
					s.out.Close()
					delete(sessions, k)
				}
			}
			mu.Unlock()
		}
	}()
	buf := make([]byte, 65535)
	for {
		nr, raddr, err := c.ReadFrom(buf)
		if err != nil {
			mu.Lock()
			for _, s := range sessions {
				s.out.Close()
			}
			mu.Unlock()
			return
		}
		src, ok := srcAddr(raddr)
		if !ok || (from != nil && !from[src]) || e.ov.Panicking() {
			continue
		}
		key := raddr.String()
		mu.Lock()
		s := sessions[key]
		if s == nil {
			out, err := net.Dial("udp", net.JoinHostPort(inboundHost, strconv.Itoa(int(port))))
			if err != nil {
				mu.Unlock()
				continue
			}
			s = &sess{out: out}
			sessions[key] = s
			go func(out net.Conn, back net.Addr) { // answers back to the sender
				b := make([]byte, 65535)
				for {
					m, err := out.Read(b)
					if err != nil {
						return
					}
					mu.Lock()
					if x := sessions[key]; x != nil {
						x.last = time.Now()
					}
					mu.Unlock()
					if !e.ov.Panicking() {
						c.WriteTo(b[:m], back)
					}
				}
			}(out, raddr)
		}
		s.last = time.Now()
		out := s.out
		mu.Unlock()
		out.Write(buf[:nr])
	}
}
