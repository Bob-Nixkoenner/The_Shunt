package splitstack

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/miekg/dns"
)

// dnsLab is an engine whose direct route ends at a local DNS server (answers
// 192.0.2.9, UDP and TCP); every address dialled directly is noted.
type dnsLab struct {
	t    *testing.T
	e    *Engine
	apps *netstack.Net
	mu   sync.Mutex
	app  string
	out  []string
}

func newDNSLab(t *testing.T, cfg map[string]any) *dnsLab {
	t.Helper()
	l := &dnsLab{t: t}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 9)}}
		w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go dns.ActivateAndServe(nil, pc, h)
	go dns.ActivateAndServe(tl, nil, h)
	b, _ := json.Marshal(cfg)
	appDev, apps, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2"), netip.MustParseAddr("fd11:5ee:bad:c0de::2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	t.Cleanup(func() { appDev.Close(); stop(); pc.Close(); tl.Close() })
	l.apps = apps
	l.e, err = New(Options{Link: link, HealthEvery: time.Hour,
		Owner: func(int, netip.AddrPort, netip.AddrPort) string { l.mu.Lock(); defer l.mu.Unlock(); return l.app },
		DialDirect: func(ctx context.Context, network, addr string) (net.Conn, error) {
			l.mu.Lock()
			l.out = append(l.out, network+" "+addr)
			l.mu.Unlock()
			var d net.Dialer
			if network == "udp" {
				return d.DialContext(ctx, "udp", pc.LocalAddr().String())
			}
			return d.DialContext(ctx, "tcp", tl.Addr().String())
		}}, string(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.e.Stop)
	return l
}

func (l *dnsLab) as(app string) { l.mu.Lock(); l.app = app; l.mu.Unlock() }

// direct returns what was dialled directly since the last call.
func (l *dnsLab) direct() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.Join(slices.Compact(l.out), ", ")
	l.out = nil
	return s
}

// udp asks dst for name over a socket that takes packets from anybody; the
// answer must come from dst.
func (l *dnsLab) udp(dst, name string) string {
	l.t.Helper()
	to := netip.MustParseAddrPort(dst)
	src := netip.MustParseAddr("10.111.0.2")
	if to.Addr().Is6() {
		src = netip.MustParseAddr("fd11:5ee:bad:c0de::2")
	}
	c, err := l.apps.ListenUDPAddrPort(netip.AddrPortFrom(src, 0))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.WriteTo(packQuery(name, 9), net.UDPAddrFromAddrPort(to))
	buf := make([]byte, 1500)
	n, from, err := c.ReadFrom(buf)
	if err != nil {
		return "no answer"
	}
	if from.String() != to.String() {
		l.t.Errorf("asked %s, the answer came from %s", to, from)
	}
	_, s := answerText(buf[:n])
	return s
}

func (l *dnsLab) tcp(dst, name string) string {
	s, err := resolveTCP(l.apps, netip.MustParseAddrPort(dst), name)
	if err != nil {
		return "refused"
	}
	return s
}

// connect opens a TCP connection as an app and says whether it was refused.
func (l *dnsLab) connect(dst string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := l.apps.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(dst))
	if err == nil {
		c.Close()
		return "open"
	}
	if ctx.Err() != nil {
		return "timeout"
	}
	return "refused"
}

func (l *dnsLab) want(what, got, want string) {
	l.t.Helper()
	if got != want {
		l.t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func adsList(t *testing.T) []map[string]string {
	p := t.TempDir() + "/ads"
	if err := os.WriteFile(p, []byte("ads.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []map[string]string{{"name": "ads", "path": p}}
}

const google = "8.8.8.8:53"

// Redirect: an app that asks 8.8.8.8 gets the answer of its route's DNS, with
// the filter and the domain rules, and from the address it asked.
func TestDNSRedirect(t *testing.T) {
	home, homeAsked := wgDNSLog(t, 1)
	work, workAsked := wgDNSLog(t, 2)
	l := newDNSLab(t, map[string]any{
		"tunnels": []map[string]string{{"name": "home", "conf": home}, {"name": "work", "conf": work}},
		"default": "tunnel:home", "direct_dns": "192.0.2.53", "blocklists": adsList(t), "unfiltered": []string{"free"},
		"apps":    map[string]string{"dir": "direct", "stop": "block"},
		"app_dns": map[string]string{"app": "redirect", "dir": "redirect", "stop": "redirect", "free": "redirect"},
		"rules":   []map[string]any{{"domains": []string{"work.test"}, "route": "tunnel:work"}, {"cidr": []string{"8.8.8.8"}, "route": "direct"}},
	})
	l.as("app")
	for _, dst := range []string{google, "192.168.178.1:53", "[2001:4860:4860::8888]:53", DNSAddr + ":53"} {
		l.want("udp "+dst, l.udp(dst, "fine.test."), "192.0.2.1")
		l.want("tcp "+dst, l.tcp(dst, "fine.test."), "192.0.2.1")
		l.want("udp filter "+dst, l.udp(dst, "ads.test."), "rcode NXDOMAIN")
		l.want("tcp filter "+dst, l.tcp(dst, "ads.test."), "rcode NXDOMAIN")
		l.want("udp rule "+dst, l.udp(dst, "x.work.test."), "192.0.2.2")
		l.want("tcp rule "+dst, l.tcp(dst, "x.work.test."), "192.0.2.2")
	}
	l.want("went out directly", l.direct(), "")
	if _, n, recent := dnsStatus(l.e); n != 8 || len(recent) != 8 || recent[0] != "app ads.test" {
		t.Errorf("dns_blocked %d, recent %q", n, recent)
	}
	if slices.Contains(homeAsked(), "ads.test") || slices.Contains(homeAsked(), "x.work.test") || len(workAsked()) != 8 {
		t.Errorf("home asked for %q, work for %q", homeAsked(), workAsked())
	}

	l.as("free") // not filtered, but still our DNS
	l.want("unfiltered", l.udp(google, "ads.test."), "192.0.2.1")

	l.as("dir") // the direct route's DNS server, not 8.8.8.8
	l.want("direct udp", l.udp(google, "fine.test."), "192.0.2.9")
	l.want("direct tcp", l.tcp(google, "fine.test."), "192.0.2.9")
	l.want("went out directly", l.direct(), "udp 192.0.2.53:53, tcp 192.0.2.53:53")

	l.as("stop") // route block wins
	l.want("blocked udp", l.udp(google, "fine.test."), "rcode REFUSED")
	l.want("blocked tcp", l.tcp(google, "fine.test."), "refused")

	l.as("other") // no choice, default allow: as ever (the cidr rule sends it out directly)
	l.want("allow udp", l.udp(google, "ads.test."), "192.0.2.9")
	l.want("allow tcp", l.tcp(google, "ads.test."), "192.0.2.9")
	l.want("went out directly", l.direct(), "udp 8.8.8.8:53, tcp 8.8.8.8:53")
}

// Encrypted DNS to foreign servers is refused at once for redirect and block,
// ordinary HTTPS is not touched.
func TestDNSModeEncrypted(t *testing.T) {
	l := newDNSLab(t, map[string]any{"default": "direct", "app_dns": map[string]string{"re": "redirect", "no": "block"}})
	for app, enc := range map[string]string{"re": "refused", "no": "refused", "other": "open"} {
		l.as(app)
		l.want(app+" DoT", l.connect("8.8.8.8:853"), enc)
		l.want(app+" DoT elsewhere", l.connect("203.0.113.9:853"), enc)
		l.want(app+" DoT v6", l.connect("[2620:fe::fe]:853"), enc)
		l.want(app+" DoH by address", l.connect("1.1.1.1:443"), enc)
		l.want(app+" DoH by address v6", l.connect("[2001:4860:4860::8844]:443"), enc)
		l.want(app+" website", l.connect("104.16.249.249:443"), "open")
		l.want(app+" http on a resolver", l.connect("1.1.1.1:80"), "open")
		l.direct()
		if enc == "refused" { // QUIC and DoQ: nothing leaves
			for _, dst := range []string{"8.8.8.8:853", "8.8.8.8:443"} {
				c, err := l.apps.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(dst))
				if err != nil {
					t.Fatal(err)
				}
				c.Write(packQuery("x.test.", 1))
				time.Sleep(50 * time.Millisecond)
				c.Close()
			}
			l.want(app+" udp went out", l.direct(), "")
		}
	}
	if n, _, _ := dnsStatus(l.e); n < 14 {
		t.Errorf("blocked = %d: refused connections not counted", n)
	}
}

// Block: no DNS from anywhere, refused at once; everything else goes on.
func TestDNSModeBlock(t *testing.T) {
	l := newDNSLab(t, map[string]any{"default": "direct", "app_dns": map[string]string{"no": "block"}})
	l.as("no")
	start := time.Now()
	for _, dst := range []string{DNSAddr + ":53", google, "192.168.178.1:53"} {
		l.want("udp "+dst, l.udp(dst, "fine.test."), "rcode REFUSED")
		l.want("tcp "+dst, l.tcp(dst, "fine.test."), "refused")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("refusing took %s", d)
	}
	l.want("went out directly", l.direct(), "")
	l.want("https", l.connect("203.0.113.9:443"), "open")
	l.as("other")
	l.want("another app", l.udp(DNSAddr+":53", "fine.test."), "192.0.2.9")
}

// Redirect for all, with exceptions; an unknown owner gets the default.
func TestDNSModeDefault(t *testing.T) {
	l := newDNSLab(t, map[string]any{"default": "direct", "direct_dns": "192.0.2.53", "dns_mode": "redirect",
		"app_dns": map[string]string{"work.exe": "allow", "no": "block"}})
	for app, want := range map[string]string{
		"any": "udp 192.0.2.53:53", "": "udp 192.0.2.53:53", `c:\x\work.exe`: "udp 8.8.8.8:53", "no": "",
	} {
		l.as(app)
		l.udp(google, "fine.test.")
		l.want("app "+app, l.direct(), want)
	}
}

func TestDNSModeConfig(t *testing.T) {
	for js, ok := range map[string]bool{
		`{}`:                           true,
		`{"dns_mode":"allow"}`:         true,
		`{"dns_mode":"redirect"}`:      true,
		`{"dns_mode":"block"}`:         false,
		`{"dns_mode":"Redirect"}`:      false,
		`{"app_dns":{"1":"block"}}`:    true,
		`{"app_dns":{"1":""}}`:         false,
		`{"app_dns":{"1":"nxdomain"}}`: false,
		`{"app_dns":{"":"allow"}}`:     false,
	} {
		if err := CheckConfig(js); (err == nil) != ok {
			t.Errorf("%s: %v", js, err)
		}
	}
	if m := (&Engine{}).dnsMode("x"); m != DNSAllow {
		t.Errorf("mode without a config: %q", m)
	}
}

// A new mode applies to connections that are open: they are cut, the same
// socket's next query takes the new way. Other apps keep theirs.
func TestDNSModeLiveChange(t *testing.T) {
	cfg := func(modes string) string {
		return `{"default":"direct","direct_dns":"192.0.2.53","app_dns":{` + modes + `}}`
	}
	l := newDNSLab(t, map[string]any{"default": "direct", "direct_dns": "192.0.2.53"})
	open := func(dst string) net.Conn {
		c, err := l.apps.DialContextTCPAddrPort(context.Background(), netip.MustParseAddrPort(dst))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	alive := func(c net.Conn, wait time.Duration) bool {
		c.SetReadDeadline(time.Now().Add(wait))
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	l.as("other")
	keep := open("8.8.8.8:853")
	defer keep.Close()
	l.as("app")
	dot, web := open("8.8.8.8:853"), open("203.0.113.9:443")
	defer dot.Close()
	defer web.Close()
	u, err := l.apps.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(google))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ask := func() string {
		buf := make([]byte, 1500)
		u.SetDeadline(time.Now().Add(3 * time.Second))
		u.Write(packQuery("fine.test.", 3))
		n, err := u.Read(buf)
		if err != nil {
			return err.Error()
		}
		_, s := answerText(buf[:n])
		return s
	}
	l.want("before", ask(), "192.0.2.9")
	l.direct()
	for _, c := range []struct{ modes, answer, out string }{
		{`"app":"redirect"`, "192.0.2.9", "udp 192.0.2.53:53"},
		{`"app":"block"`, "rcode REFUSED", ""},
		{``, "192.0.2.9", "udp 8.8.8.8:53"},
	} {
		if err := l.e.SetRules(cfg(c.modes)); err != nil {
			t.Fatal(err)
		}
		l.want(c.modes, ask(), c.answer)
		l.want(c.modes+" went out", l.direct(), c.out)
		// a while: a connection whose handshake is not through yet is cut after it
		if strings.Contains(c.modes, "redirect") && alive(dot, 5*time.Second) {
			t.Error("DoT connection survived the change to redirect")
		}
	}
	if !alive(web, 300*time.Millisecond) || !alive(keep, 300*time.Millisecond) {
		t.Error("an ordinary connection or another app's was cut")
	}
}

// A pass lifts the mode and its end cuts what it let through; panic wins.
func TestDNSModePanicAndPass(t *testing.T) {
	l := newDNSLab(t, map[string]any{"default": "direct", "direct_dns": "192.0.2.53", "app_dns": map[string]string{"app": "redirect", "no": "block"}})
	l.as("app")
	l.e.Pass(time.Minute)
	l.want("pass", l.udp(google, "fine.test."), "192.0.2.9")
	l.want("pass went out", l.direct(), "udp 8.8.8.8:53")
	c, err := l.apps.DialContextTCPAddrPort(context.Background(), netip.MustParseAddrPort("8.8.8.8:853"))
	if err != nil {
		t.Fatalf("DoT during a pass: %v", err)
	}
	defer c.Close()
	l.as("no")
	l.want("pass, blocked app", l.udp(DNSAddr+":53", "fine.test."), "192.0.2.9")
	l.e.Pass(0)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Error("DoT connection survived the end of the pass")
	}
	l.direct()
	l.as("app")
	l.e.SetPanic(true)
	l.want("panic udp", l.udp(google, "fine.test."), "rcode REFUSED")
	l.want("panic tcp", l.tcp(google, "fine.test."), "refused")
	l.want("panic went out", l.direct(), "")
}

// Redirected queries of an app on Tor are resolved by Tor.
func TestDNSRedirectTor(t *testing.T) {
	torAddr, asked := fakeTorResolve(t)
	l := newDNSLab(t, map[string]any{"tunnels": []map[string]string{{"name": "tor", "type": "tor", "conf": "socks = " + torAddr}},
		"default": "tunnel:tor", "dns_mode": "redirect"})
	l.want("udp", l.udp(google, "u.test."), "192.0.2.7")
	l.want("tcp", l.tcp(google, "t.test."), "192.0.2.7")
	l.want("Tor asked", strings.Join(asked(), " "), "u.test t.test")
	l.want("went out directly", l.direct(), "")
}
