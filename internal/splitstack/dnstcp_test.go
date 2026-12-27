package splitstack

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/miekg/dns"
)

var ownDNS = netip.AddrPortFrom(netip.MustParseAddr(DNSAddr), 53)

// ownedEngine is newTestEngine with an owner for every connection.
func ownedEngine(t *testing.T, owner func() string, cfg map[string]any) (*Engine, *netstack.Net) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	appDev, apps, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	t.Cleanup(func() { appDev.Close(); stop() })
	e, err := New(Options{Link: link, HealthEvery: time.Hour, Owner: func(int, netip.AddrPort, netip.AddrPort) string { return owner() }}, string(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Stop)
	return e, apps
}

// openTCP opens a DNS over TCP connection as an app.
func openTCP(apps *netstack.Net, dst netip.AddrPort) (*dnsStream, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := apps.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	return &dnsStream{Conn: c}, nil
}

func packQuery(name string, id uint16) []byte {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	q.Id = id
	b, _ := q.Pack()
	return b
}

// answerText is the address of an answer, or "rcode n".
func answerText(b []byte) (id uint16, text string) {
	var r dns.Msg
	if r.Unpack(b) != nil {
		return 0, "garbage"
	}
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			return r.Id, a.A.String()
		}
	}
	return r.Id, "rcode " + dns.RcodeToString[r.Rcode]
}

// resolveTCP asks dst for one name over TCP.
func resolveTCP(apps *netstack.Net, dst netip.AddrPort, name string) (string, error) {
	c, err := openTCP(apps, dst)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, err := c.Write(packQuery(name, 7)); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return "", err
	}
	_, s := answerText(buf[:n])
	return s, nil
}

func dnsStatus(e *Engine) (blocked, dnsBlocked int64, recent []string) {
	var st struct {
		Blocked    int64          `json:"blocked"`
		DNSBlocked int64          `json:"dns_blocked"`
		DNSRecent  []blockedQuery `json:"dns_recent"`
	}
	json.Unmarshal([]byte(e.Status()), &st)
	for _, q := range st.DNSRecent {
		recent = append(recent, q.Route+" "+q.Name)
	}
	return st.Blocked, st.DNSBlocked, recent
}

// Queries over TCP to the VPN's DNS address go through the same filter,
// DoH block and domain rules as those over UDP.
func TestDNSOverTCPIsFiltered(t *testing.T) {
	home, homeAsked := wgDNSLog(t, 1)
	work, workAsked := wgDNSLog(t, 2)
	ads := t.TempDir() + "/ads"
	os.WriteFile(ads, []byte("ads.test\n"), 0o600)
	app := "app"
	e, apps := ownedEngine(t, func() string { return app }, map[string]any{
		"tunnels": []map[string]string{{"name": "home", "conf": home}, {"name": "work", "conf": work}},
		"default": "tunnel:home", "apps": map[string]string{"blocked": "block"}, "block_doh": true,
		"blocklists": []map[string]string{{"name": "ads", "path": ads}}, "unfiltered": []string{"free"},
		"rules": []map[string]any{{"domains": []string{"work.test"}, "route": "tunnel:work"}},
	})
	want := func(name, want string) {
		t.Helper()
		if got, err := resolveTCP(apps, ownDNS, name); err != nil || got != want {
			t.Errorf("%s asks %s: %q %v, want %q", app, name, got, err, want)
		}
	}
	want("fine.test.", "192.0.2.1")
	want("ads.test.", "rcode NXDOMAIN")
	want("dns.google.", "rcode NXDOMAIN")
	want("git.work.test.", "192.0.2.2")
	if _, n, recent := dnsStatus(e); n != 1 || strings.Join(recent, ",") != "app ads.test" {
		t.Errorf("dns_blocked %d, recent %q", n, recent)
	}
	if r, _ := e.routeFor(&flow{app: "app", proto: 6, dst: netip.MustParseAddrPort("192.0.2.2:443")}, false); r != "tunnel:work" {
		t.Errorf("domain rule address not learned over TCP: %q", r)
	}
	app = "free"
	want("ads.test.", "192.0.2.1")
	app = "blocked"
	if c, err := openTCP(apps, ownDNS); err == nil {
		c.Close()
		t.Error("a blocked app reached DNS over TCP")
	}
	if got := strings.Join(homeAsked(), " "); got != "fine.test ads.test" { // the second one: "free"
		t.Errorf("home was asked for %q", got)
	}
	if got := strings.Join(workAsked(), " "); got != "git.work.test" {
		t.Errorf("work was asked for %q", got)
	}
}

// Several queries on one connection, the last ones in one go, and an app
// that closes its sending side before the answers are there.
func TestDNSOverTCPStream(t *testing.T) {
	home, _ := wgDNSLog(t, 1)
	_, apps := newTestEngine(t, map[string]any{"tunnels": []map[string]string{{"name": "home", "conf": home}}, "default": "tunnel:home"})
	c, err := openTCP(apps, ownDNS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 4096)
	c.Write(packQuery("one.test.", 1))
	if n, err := c.Read(buf); err != nil {
		t.Fatal(err)
	} else if id, s := answerText(buf[:n]); id != 1 || s != "192.0.2.1" {
		t.Fatalf("first answer: %d %s", id, s)
	}
	c.Write(packQuery("two.test.", 2))
	c.Write(packQuery("three.test.", 3))
	c.Conn.(closeWriter).CloseWrite()
	got := map[uint16]string{}
	for len(got) < 2 {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("after %v: %v", got, err)
		}
		id, s := answerText(buf[:n])
		got[id] = s
	}
	if got[2] != "192.0.2.1" || got[3] != "192.0.2.1" {
		t.Errorf("answers %v", got)
	}
	if _, err := c.Read(buf); err != io.EOF {
		t.Errorf("connection not closed after the last answer: %v", err)
	}
}

// A server that does not answer over TCP is followed by the next one; a dead
// tunnel answers SERVFAIL, never another route. Tor resolves without TCP.
func TestDNSOverTCPServers(t *testing.T) {
	setFor(t, &dnsRetryAfter, 500*time.Millisecond)
	home, homeAsked := wgDNSLog(t, 1)
	torAddr, torAsked := fakeTorResolve(t)
	route := "tunnel:home"
	cfg := func() map[string]any {
		return map[string]any{
			"tunnels": []map[string]string{
				{"name": "home", "conf": strings.Replace(home, "DNS = 10.9.0.1", "DNS = 10.9.0.99", 1)},
				{"name": "tor", "type": "tor", "conf": "socks = " + torAddr},
				{"name": "broken", "conf": "[Interface]\n"}},
			"default": route, "dns_servers": []string{"10.9.0.1"}, "on_demand": true,
		}
	}
	e, apps := newTestEngine(t, cfg())
	for _, c := range []struct{ route, want string }{
		{"tunnel:home", "192.0.2.1"}, {"tunnel:tor", "192.0.2.7"}, {"tunnel:broken", "rcode SERVFAIL"},
	} {
		route = c.route
		b, _ := json.Marshal(cfg())
		if err := e.SetRules(string(b)); err != nil {
			t.Fatal(err)
		}
		if got, err := resolveTCP(apps, ownDNS, strings.TrimPrefix(c.route, "tunnel:")+".test."); err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.route, got, err, c.want)
		}
	}
	if h, o := strings.Join(homeAsked(), " "), strings.Join(torAsked(), " "); h != "home.test" || o != "tor.test" {
		t.Errorf("home asked for %q, tor for %q", h, o)
	}
}

// Panic closes a DNS connection that is open, and new ones are refused.
func TestDNSOverTCPPanic(t *testing.T) {
	home, _ := wgDNSLog(t, 1)
	e, apps := newTestEngine(t, map[string]any{"tunnels": []map[string]string{{"name": "home", "conf": home}}, "default": "tunnel:home"})
	c, err := openTCP(apps, ownDNS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 4096)
	c.Write(packQuery("one.test.", 1))
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	e.SetPanic(true)
	start := time.Now()
	c.Write(packQuery("two.test.", 2))
	if n, err := c.Read(buf); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("open connection after panic: %d bytes, %v after %s", n, err, time.Since(start))
	}
	if _, err := resolveTCP(apps, ownDNS, "x.test."); err == nil {
		t.Error("DNS over TCP during panic")
	}
}
