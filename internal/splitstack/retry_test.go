package splitstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/miekg/dns"
)

// offlineNet is the direct route of a device that can be offline: while it
// is, nothing can be dialed; online, its DNS server knows vpn.test
// (127.0.0.1). asked and dialed are what went out directly.
type offlineNet struct {
	online atomic.Bool
	dns    string

	mu            sync.Mutex
	asked, dialed []string
}

func newOfflineNet(t *testing.T) *offlineNet {
	t.Helper()
	n := &offlineNet{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.dns = pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		n.mu.Lock()
		n.asked = append(n.asked, q.Question[0].Name)
		n.mu.Unlock()
		r := new(dns.Msg)
		r.SetReply(q)
		if q.Question[0].Name == "vpn.test." && q.Question[0].Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "vpn.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(127, 0, 0, 1)}}
		}
		w.WriteMsg(r)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return n
}

func (n *offlineNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasSuffix(addr, ":53") {
		n.mu.Lock()
		n.dialed = append(n.dialed, addr)
		n.mu.Unlock()
	}
	if !n.online.Load() {
		return nil, errors.New("network is unreachable")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, n.dns)
}

// leaks: everything that went out directly except the endpoint's name.
func (n *offlineNet) leaks() (out []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	out = append(out, n.dialed...)
	for _, a := range n.asked {
		if a != "vpn.test." {
			out = append(out, a)
		}
	}
	return out
}

func startWith(t *testing.T, o Options, cfg map[string]any) (*Engine, *netstack.Net) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	appDev, apps, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	t.Cleanup(func() { appDev.Close(); stop() })
	o.Link = link
	e, err := New(o, string(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Stop)
	return e, apps
}

func waitUp(e *Engine, name string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if up, _ := tunnelState(e, name); up {
			return true
		}
	}
	return false
}

// The phone is offline when the VPN starts: the endpoint's name does not
// resolve. A tunnel that is not on demand (here: inbound ports) must come up
// once there is a network, and its apps stay blocked until then.
func TestTunnelComesUpAfterOfflineStart(t *testing.T) {
	for _, how := range []string{"NetworkChanged", "SetNetwork"} {
		t.Run(how, func(t *testing.T) {
			n := newOfflineNet(t)
			conf := strings.Replace(wgDNSServer(t, 1, "DNS = 10.9.0.1\n"), "127.0.0.1:", "vpn.test:", 1)
			e, apps := startWith(t, Options{DialDirect: n.dial, HealthEvery: 50 * time.Millisecond}, map[string]any{
				"tunnels":   []map[string]any{{"name": "a", "conf": conf, "inbound": []string{"tcp/15717"}}},
				"default":   "tunnel:a",
				"on_demand": true,
			})
			if up, idle := tunnelState(e, "a"); up || idle {
				t.Fatalf("offline: up=%v idle=%v", up, idle)
			}
			if got, err := resolve(apps, "x.test."); err != nil || got != "rcode 5" {
				t.Fatalf("offline: the query must be refused: %q %v", got, err)
			}
			n.online.Store(true)
			if got, err := resolve(apps, "y.test."); err != nil || got != "rcode 5" && got != "192.0.2.1" {
				t.Fatalf("not up yet: %q %v", got, err)
			}
			if how == "NetworkChanged" {
				e.NetworkChanged()
			} else {
				e.SetNetwork("wifi", "") // Android's only call when it was offline before
			}
			if !waitUp(e, "a", 3*time.Second) {
				t.Fatalf("still down with a network: %s", e.Status())
			}
			if got, err := resolve(apps, "z.test."); err != nil || got != "192.0.2.1" {
				t.Errorf("query through the tunnel: %q %v", got, err)
			}
			if e.tunnel("a").stopInbound == nil {
				t.Error("no inbound listeners")
			}
			if l := n.leaks(); len(l) > 0 {
				t.Errorf("went out directly: %v", l)
			}
		})
	}
}

// Without any event (the router comes back, the Wi-Fi never went away) the
// timer brings the tunnel up.
func TestTunnelRetriesByItself(t *testing.T) {
	setFor(t, &retryFirst, 30*time.Millisecond)
	setFor(t, &retryMax, 100*time.Millisecond)
	n := newOfflineNet(t)
	conf := strings.Replace(wgDNSServer(t, 1, "DNS = 10.9.0.1\n"), "127.0.0.1:", "vpn.test:", 1)
	e, apps := startWith(t, Options{DialDirect: n.dial}, map[string]any{
		"tunnels": []map[string]any{{"name": "a", "conf": conf}},
		"default": "tunnel:a",
	})
	time.Sleep(300 * time.Millisecond) // some tries fail
	if up, _ := tunnelState(e, "a"); up {
		t.Fatal("up without a network")
	}
	n.online.Store(true)
	if !waitUp(e, "a", 3*time.Second) {
		t.Fatalf("still down with a network: %s", e.Status())
	}
	if got, err := resolve(apps, "x.test."); err != nil || got != "192.0.2.1" {
		t.Errorf("query through the tunnel: %q %v", got, err)
	}
	select {
	case <-e.retryDone:
	case <-time.After(time.Second):
		t.Error("the loop goes on although every tunnel is up")
	}
}

// Tunnels inside a carrier that was down come up with it: WireGuard and
// OpenVPN (here a program that ends at once: it counts that it was started).
func TestViaTunnelsComeUpWithCarrier(t *testing.T) {
	n := newOfflineNet(t)
	l, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	outerConf, outerSrv := testServer(t, "outer", port, nil, fmt.Sprintf("vpn.test:%d", port))
	innerBind := &tunnelBind{carrier: outerSrv, v4: netip.MustParseAddr("10.9.0.1")}
	innerConf, _ := testServer(t, "inner", 51904, innerBind, "10.9.0.1:51904")
	e, apps := startWith(t, Options{DialDirect: n.dial}, map[string]any{
		"tunnels": []map[string]any{
			{"name": "inner", "conf": innerConf, "via": "outer"},
			{"name": "ovpn", "type": "openvpn", "conf": testOVPN, "via": "outer"},
			{"name": "outer", "conf": outerConf},
		},
		"default":   "tunnel:inner",
		"on_demand": true,
		"openvpn":   "/bin/true",
		"work_dir":  t.TempDir(),
	})
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: apps.DialContext, DisableKeepAlives: true}}
	page := func() string {
		r, err := c.Get("http://10.9.0.1/")
		if err != nil {
			return "error"
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	if got := page(); got != "error" {
		t.Fatalf("offline: %q", got)
	}
	if e.tunnel("ovpn").ovpnTunnel() != nil {
		t.Fatal("openvpn started without its carrier")
	}
	n.online.Store(true)
	e.NetworkChanged()
	if !waitUp(e, "outer", 3*time.Second) || !waitUp(e, "inner", 3*time.Second) {
		t.Fatalf("still down with a network: %s", e.Status())
	}
	if got := page(); got != "tunnel=inner" {
		t.Errorf("app on the inner tunnel: %q", got)
	}
	for i := 0; i < 100 && e.tunnel("ovpn").ovpnTunnel() == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if e.tunnel("ovpn").ovpnTunnel() == nil {
		t.Errorf("openvpn not started: %s", e.Status())
	}
	if l := n.leaks(); len(l) > 0 {
		t.Errorf("went out directly: %v", l)
	}
}

// engineGoroutines counts goroutines of the retry loop and of WireGuard devices.
func engineGoroutines() int {
	buf := make([]byte, 1<<20)
	s := string(buf[:runtime.Stack(buf, true)])
	return strings.Count(s, ".retryLoop(") + strings.Count(s, "device.(*Device).RoutineTUNEventReader(")
}

// Stop during a lookup that hangs returns soon, and nothing is left: not the
// loop, not a tunnel that a late wake-up makes.
func TestStopEndsRetry(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0") // a DNS server that never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var hang atomic.Bool
	hanging := make(chan struct{}, 100)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if !hang.Load() {
			return nil, errors.New("network is unreachable")
		}
		hanging <- struct{}{}
		var d net.Dialer
		return d.DialContext(ctx, network, silent.LocalAddr().String())
	}
	conf := wgDNSServer(t, 1, "")
	// the server of the test counts too; a goroutine shows its name only once it has run
	before := engineGoroutines()
	for i := 0; i < 100 && before < 1; i++ {
		time.Sleep(20 * time.Millisecond)
		before = engineGoroutines()
	}
	if before != 1 {
		t.Fatalf("%d goroutines at the start, want 1", before)
	}
	named := strings.Replace(conf, "127.0.0.1:", "vpn.test:", 1)
	e, _ := startWith(t, Options{DialDirect: dial}, map[string]any{
		"tunnels": []map[string]any{
			{"name": "a", "conf": named, "inbound": []string{"tcp/15718"}},
			{"name": "sleeper", "conf": conf},
		},
		"on_demand": true,
	})
	hang.Store(true)
	e.NetworkChanged()
	select {
	case <-hanging:
	case <-time.After(3 * time.Second):
		t.Fatal("no retry after the network change")
	}
	start := time.Now()
	e.Stop()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Stop took %s", d)
	}
	if e.wake("sleeper") != nil {
		t.Error("a stopped engine woke a tunnel")
	}
	e.NetworkChanged() // must not block or panic
	n := engineGoroutines()
	for i := 0; i < 100 && n > before; i++ {
		time.Sleep(20 * time.Millisecond)
		n = engineGoroutines()
	}
	if n > before {
		t.Errorf("%d goroutines left after Stop, %d before", n, before)
	}
}

// A broken file does not come right by trying again.
func TestRetryable(t *testing.T) {
	good := "[Interface]\nPrivateKey = aL2Zz0tqcVnxTn2lOlvXgNKHTk4Xkm9bXkUa0r6yMGo=\nAddress = 10.9.0.3/32\n[Peer]\nPublicKey = aL2Zz0tqcVnxTn2lOlvXgNKHTk4Xkm9bXkUa0r6yMGo=\nEndpoint = vpn.test:1\nAllowedIPs = 0.0.0.0/0\n"
	all := []tunnelConf{
		{Name: "wg", Type: typeWireGuard, Conf: good},
		{Name: "broken", Type: typeWireGuard, Conf: "[Interface]\n"},
		{Name: "inner", Type: typeWireGuard, Conf: good, Via: "wg"},
		{Name: "lost", Type: typeWireGuard, Conf: good, Via: "tor"},
		{Name: "tor", Type: typeTor},
		{Name: "ovpn", Type: typeOpenVPN, Conf: testOVPN},
		{Name: "ovpn2", Type: typeOpenVPN, Conf: testOVPN, Via: "wg"},
	}
	e := &Engine{ovpnExe: "/bin/true"}
	want := map[string]bool{"wg": true, "inner": true, "ovpn2": true}
	for _, c := range all {
		if got := e.retryable(c, all); got != want[c.Name] {
			t.Errorf("%s: retryable %v, want %v", c.Name, got, want[c.Name])
		}
	}
}
