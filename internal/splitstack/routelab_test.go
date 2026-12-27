package splitstack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// routeLab is an engine whose connections say which way they took: the far
// end greets with the tunnel's tag, or with "direct" on the direct route.
type routeLab struct {
	t    *testing.T
	e    *Engine
	apps *netstack.Net

	mu   sync.Mutex
	app  string
	out  []string          // dialled past the tunnels: "tcp 192.0.2.1:80", bound to network 7: "net7 tcp …"
	lan  map[string]string // address (192.168.178.2:51820) -> where it really is, on the network now
	hits map[string]int    // how often an address of lan was dialled
	gone map[int64]bool    // networks the phone has left: their sockets fail
}

// labServer is a WireGuard server with a machine behind it (192.168.178.20
// and .21: any TCP port 80 or 9100) and a DNS server (answers 192.0.2.<id>).
type labServer struct{ conf, addr string }

func newLabServer(t *testing.T, tag string, id byte) labServer {
	t.Helper()
	spriv, _ := wgtypes.GeneratePrivateKey()
	cpriv, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	addrs := []netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("192.168.178.20"), netip.MustParseAddr("192.168.178.21"), netip.MustParseAddr("192.0.2.1")}
	stun, snet, err := netstack.CreateNetTUN(addrs, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	cpub, spub := cpriv.PublicKey(), spriv.PublicKey()
	if err := sdev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.9.0.3/32\n", spriv[:], port, cpub[:], psk[:])); err != nil {
		t.Fatal(err)
	}
	sdev.Up()
	t.Cleanup(sdev.Close)
	for _, a := range addrs {
		for _, p := range []uint16{80, 9100} {
			l, err := snet.ListenTCPAddrPort(netip.AddrPortFrom(a, p))
			if err != nil {
				t.Fatal(err)
			}
			go greet(l, tag)
		}
	}
	u, _ := snet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.1:53"))
	go dns.ActivateAndServe(nil, u, answerWith(id))
	b64 := func(k wgtypes.Key) string { return base64.StdEncoding.EncodeToString(k[:]) }
	return labServer{addr: fmt.Sprintf("127.0.0.1:%d", port), conf: fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nAddress = 10.9.0.3/32\nDNS = 10.9.0.1\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\n",
		b64(cpriv), b64(spub), b64(psk), port)}
}

func answerWith(id byte) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, id)}}
		w.WriteMsg(r)
	})
}

// greet answers every connection with tag and keeps it open.
func greet(l net.Listener, tag string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			io.WriteString(c, tag+"\n")
			io.Copy(io.Discard, c)
			c.Close()
		}()
	}
}

func newRouteLab(t *testing.T, cfg string) *routeLab {
	t.Helper()
	l := &routeLab{t: t, app: "app", lan: map[string]string{}, hits: map[string]int{}, gone: map[int64]bool{}}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go greet(tl, "direct")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go dns.ActivateAndServe(nil, pc, answerWith(9))
	appDev, apps, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	t.Cleanup(func() { appDev.Close(); stop(); tl.Close(); pc.Close() })
	l.apps = apps
	dial := func(ctx context.Context, id int64, network, addr string) (net.Conn, error) {
		l.mu.Lock()
		if l.gone[id] {
			l.mu.Unlock()
			return nil, errors.New("network is gone")
		}
		to, known := l.lan[addr]
		if !known {
			what := network + " " + addr
			if id != 0 {
				what = fmt.Sprintf("net%d %s", id, what)
			}
			l.out = append(l.out, what)
			to = tl.Addr().String()
			if network == "udp" {
				to = pc.LocalAddr().String()
			}
		}
		l.hits[addr]++
		l.mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	o := Options{Link: link, HealthEvery: time.Hour, DialOn: dial,
		DialDirect: func(ctx context.Context, network, addr string) (net.Conn, error) { return dial(ctx, 0, network, addr) },
		Owner:      func(int, netip.AddrPort, netip.AddrPort) string { l.mu.Lock(); defer l.mu.Unlock(); return l.app }}
	l.e, err = New(o, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.e.Stop)
	return l
}

func (l *routeLab) asked(addr string) int { l.mu.Lock(); defer l.mu.Unlock(); return l.hits[addr] }

func (l *routeLab) as(app string) *routeLab { l.mu.Lock(); l.app = app; l.mu.Unlock(); return l }

// open connects as the current app; way is the greeting, "refused" or "silent".
func (l *routeLab) open(dst string) (c net.Conn, way string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := l.apps.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(dst))
	if err != nil {
		return nil, "refused"
	}
	l.t.Cleanup(func() { c.Close() })
	b := make([]byte, 64)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(b)
	if err != nil {
		return c, "refused" // cut right after the handshake: also no way out
	}
	return c, strings.TrimSpace(string(b[:n]))
}

func (l *routeLab) want(what, dst, way string) net.Conn {
	l.t.Helper()
	c, got := l.open(dst)
	if got != way {
		l.t.Errorf("%s: %s went %q, want %q", what, dst, got, way)
	}
	return c
}

// cutSoon: the connection ends within a moment; stays: it does not.
func (l *routeLab) cutSoon(what string, c net.Conn) {
	l.t.Helper()
	if alive(c, 3*time.Second) {
		l.t.Errorf("%s: the old connection keeps running", what)
	}
}

func (l *routeLab) stays(what string, c net.Conn) {
	l.t.Helper()
	if !alive(c, 300*time.Millisecond) {
		l.t.Errorf("%s: the connection was cut", what)
	}
}

func alive(c net.Conn, wait time.Duration) bool {
	if c == nil {
		return false
	}
	c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// direct returns what went past the tunnels since the last call.
func (l *routeLab) direct() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := slices.Clone(l.out)
	l.out = nil
	return s
}

func (l *routeLab) rules(cfg string) {
	l.t.Helper()
	if err := l.e.SetRules(cfg); err != nil {
		l.t.Fatal(err)
	}
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }
