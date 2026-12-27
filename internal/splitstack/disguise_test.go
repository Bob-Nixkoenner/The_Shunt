package splitstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/conn"
)

// countBind counts what a tunnel sends: handshake initiations, filler (the
// 20-byte STUN packet the disguise starts with) and everything.
type countBind struct {
	conn.Bind
	ini, stun *atomic.Int32
}

func (b countBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, p := range bufs {
		if len(p) == 148 && p[0] == 1 {
			b.ini.Add(1)
		}
		// by STUN's magic cookie: a random filler packet can have 20 bytes too
		if len(p) == 20 && string(p[4:8]) == "\x21\x12\xa4\x42" {
			b.stun.Add(1)
		}
	}
	return b.Bind.Send(bufs, ep)
}

// The switch of the config reaches the tunnel however it is made: woken from
// sleep, woken again after the next sleep, or without on demand.
func TestDisguiseOnDemand(t *testing.T) {
	old := idleAfter
	idleAfter = 300 * time.Millisecond
	defer func() { idleAfter = old }()
	for _, on := range []bool{true, false} {
		var ini, stun atomic.Int32
		cfg, _ := json.Marshal(map[string]any{"tunnels": []map[string]any{
			{"name": "t", "conf": wgDNSServer(t, 1, "DNS = 10.9.0.1\n"), "disguise": on},
		}, "default": "tunnel:t", "on_demand": true})
		appDev, apps, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, []netip.Addr{netip.MustParseAddr(DNSAddr)}, 1280)
		link, stop := TunLink(appDev, 1280)
		e, err := New(Options{Link: link, HealthEvery: 100 * time.Millisecond, NewBind: func() conn.Bind {
			return countBind{conn.NewDefaultBind(), &ini, &stun}
		}}, string(cfg))
		if err != nil {
			t.Fatal(err)
		}
		if ini.Load()+stun.Load() != 0 {
			t.Error("a sleeping tunnel sends")
		}
		for round := int32(1); round <= 2; round++ {
			if ip, err := resolve(apps, "example.org."); err != nil || ip != "192.0.2.1" {
				t.Fatalf("disguise %v, round %d: %s %v", on, round, ip, err)
			}
			if i, s := ini.Load(), stun.Load(); i < round || (on && s != i) || (!on && s != 0) {
				t.Errorf("disguise %v, round %d: %d handshakes, %d with filler", on, round, i, s)
			}
			for i := 0; i < 200 && !e.tunnel("t").dormant; i++ {
				time.Sleep(50 * time.Millisecond)
			}
			if !e.tunnel("t").dormant {
				t.Fatal("does not go to sleep")
			}
		}
		e.Stop()
		stop()
		appDev.Close()
	}
}

// Both tunnels of a WireGuard-in-WireGuard pair disguised.
func TestDisguiseVia(t *testing.T) {
	l, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	outerConf, outerSrv := testServer(t, "outer", port, nil, fmt.Sprintf("127.0.0.1:%d", port))
	innerConf, _ := testServer(t, "inner", 51903, &tunnelBind{carrier: outerSrv, v4: netip.MustParseAddr("10.9.0.1")}, "10.9.0.1:51903")
	e := &Engine{tunnels: map[string]*wgTunnel{}}
	var ini, stun atomic.Int32
	outer, err := newWGTunnel(t.Context(), "outer", outerConf, nil, countBind{conn.NewDefaultBind(), &ini, &stun}, nil, 1280, e.disguise("outer", true))
	if err != nil {
		t.Fatal(err)
	}
	defer outer.dev.Close()
	e.tunnels["outer"] = outer
	inner, err := e.newWGVia(t.Context(), tunnelConf{Name: "inner", Conf: innerConf, Via: "outer", Disguise: true}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer inner.dev.Close()
	if got := get(t, inner.net); got != "tunnel=inner" {
		t.Fatalf("inner through outer: %s", got)
	}
	if err := e.reconnect(inner); err != nil {
		t.Fatal(err)
	}
	if got := get(t, inner.net); got != "tunnel=inner" {
		t.Fatalf("inner after reconnect: %s", got)
	}
	if ini.Load() < 1 || stun.Load() != ini.Load() {
		t.Errorf("outer: %d handshakes, %d with filler", ini.Load(), stun.Load())
	}
}

// Windows pins the sockets through Options.BindUp: it must see the wrapped
// bind's interface, at the start and after a reconnect.
type pinBind struct {
	conn.Bind
	pins *atomic.Int32
}

func (b pinBind) BindSocketToInterface4(uint32, bool) error { b.pins.Add(1); return nil }
func (b pinBind) BindSocketToInterface6(uint32, bool) error { return nil }

func TestDisguiseBindUp(t *testing.T) {
	var pins atomic.Int32
	up := func(b conn.Bind) error {
		s, ok := b.(conn.BindSocketToInterface)
		if !ok {
			return errors.New("cannot be pinned")
		}
		return s.BindSocketToInterface4(1, false)
	}
	e := &Engine{o: Options{BindUp: up}, tunnels: map[string]*wgTunnel{}}
	wt, err := newWGTunnel(t.Context(), "t", wgDNSServer(t, 1, ""), nil, pinBind{conn.NewDefaultBind(), &pins}, up, 1280, e.disguise("t", true))
	if err != nil {
		t.Fatal(err)
	}
	defer wt.dev.Close()
	if err := e.reconnect(wt); err != nil || pins.Load() != 2 {
		t.Fatalf("%v, pinned %d times", err, pins.Load())
	}
}

// A network that drops every handshake: the tunnel hears nothing. The hint
// comes only while the network itself works.
func TestMaybeBlockedHint(t *testing.T) {
	hole, err := net.ListenPacket("udp4", "127.0.0.1:0") // takes packets, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	dl, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()
	go dns.ActivateAndServe(nil, dl, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		w.WriteMsg(r)
	}))
	var online atomic.Bool
	online.Store(true)
	asked := 0
	e := &Engine{tunnels: map[string]*wgTunnel{}, direct: netip.MustParseAddr("192.0.2.53"), o: Options{
		DialDirect: func(ctx context.Context, network, _ string) (net.Conn, error) {
			asked++
			if !online.Load() {
				return nil, errors.New("network is unreachable")
			}
			return (&net.Dialer{}).DialContext(ctx, network, dl.LocalAddr().String())
		}}}
	good := wgDNSServer(t, 1, "")
	i := strings.Index(good, "Endpoint = ")
	conf := good[:i] + "Endpoint = " + hole.LocalAddr().String() + "\nAllowedIPs = 0.0.0.0/0\n"
	for _, on := range []bool{false, true} {
		wt, err := newWGTunnel(t.Context(), "t", conf, nil, conn.NewDefaultBind(), nil, 1280, e.disguise("t", on))
		if err != nil {
			t.Fatal(err)
		}
		e.tunnels = map[string]*wgTunnel{"t": wt}
		ctx := t.Context()
		start := time.Now()
		wt.mon.Observe(time.Time{}, 0, 0, start)
		dctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		wt.net.DialContextTCPAddrPort(dctx, netip.MustParseAddrPort("10.9.0.1:7"))
		cancel()
		st := wt.status()
		if st.TX < 148 || st.RX != 0 || st.Handshake != 0 {
			t.Fatalf("counters: %+v", st)
		}
		wt.mon.Observe(time.Time{}, st.RX, st.TX, start.Add(20*time.Second))
		hint := func(after time.Duration) bool {
			now := start.Add(after)
			e.noteNetwork(ctx, wt, now)
			return wt.mon.Report(now).MaybeBlocked
		}
		asked = 0
		if hint(30*time.Second) || asked != 0 {
			t.Errorf("disguise %v: hint after 30 s (direct DNS asked %d times)", on, asked)
		}
		if !hint(70*time.Second) || asked != 1 {
			t.Errorf("disguise %v: no hint after 70 s (direct DNS asked %d times)", on, asked)
		}
		online.Store(false)
		if hint(75 * time.Second) {
			t.Error("hint although the network is down")
		}
		online.Store(true)
		e.ov.SetPanic(true)
		asked = 0
		if hint(80*time.Second) || asked != 0 {
			t.Error("panic: asked the network")
		}
		e.ov.SetPanic(false)
		wt.viaName = "outer"
		if hint(80 * time.Second) {
			t.Error("hint for a tunnel inside another one")
		}
		wt.viaName = ""
		// another tunnel gets through: not the network
		other, err := newWGTunnel(ctx, "other", good, nil, conn.NewDefaultBind(), nil, 1280, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := other.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.9.0.1:53")); err == nil {
			c.Write([]byte("x"))
		}
		for i := 0; i < 100 && other.status().Handshake == 0; i++ {
			time.Sleep(50 * time.Millisecond)
		}
		e.tunnels["other"] = other
		if hint(80 * time.Second) {
			t.Error("hint although another WireGuard tunnel works")
		}
		other.dev.Close()
		wt.dev.Close()
	}
}

func TestDisguiseConfig(t *testing.T) {
	c, err := parseConfig(`{"tunnels":[{"name":"a","conf":"x","disguise":true},{"name":"b","conf":"x"}]}`)
	if err != nil || !c.Tunnels[0].Disguise || c.Tunnels[1].Disguise {
		t.Fatalf("%v %+v", err, c)
	}
}
