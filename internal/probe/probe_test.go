package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestJudge(t *testing.T) {
	rs := []RouteResult{
		{Route: "direct", Result: Result{IP: "1.1.1.1", Resolver: "9.9.9.9"}},
		{Route: "block"},
		{Route: "tunnel:good", Result: Result{IP: "2.2.2.2", Resolver: "8.8.8.8"}},
		{Route: "tunnel:leaky", Result: Result{IP: "1.1.1.1", Resolver: "8.8.8.8"}},
		{Route: "tunnel:dnsleak", Result: Result{IP: "2.2.2.2", Resolver: "9.9.9.9"}},
		{Route: "tunnel:down", Result: Result{IPErr: "x", DNSErr: "y"}},
		{Route: "tunnel:err", Verdict: "error"},
		{Route: "link:ethernet", Result: Result{IP: "1.1.1.1", Resolver: "9.9.9.9"}},
		{Route: "link:wifi"},
	}
	judge(rs)
	want := []string{"ok", "blocked", "ok", "leak", "warn", "blocked", "error", "ok", "blocked"}
	for i, w := range want {
		if rs[i].Verdict != w {
			t.Errorf("%s: got %s want %s", rs[i].Route, rs[i].Verdict, w)
		}
	}
}

func TestJudgeTor(t *testing.T) {
	d := Result{IP: "1.1.1.1", Resolver: "9.9.9.9"}
	rs := []RouteResult{
		{Route: "direct", Result: d},
		{Route: "tunnel:t1", Result: Result{Tor: true, IP: "2.2.2.2", IsTor: true}},
		{Route: "tunnel:t2", Result: Result{Tor: true, IP: "2.2.2.2", TorErr: "timeout"}},
		{Route: "tunnel:t3", Result: Result{Tor: true, IP: "2.2.2.2"}},
		{Route: "tunnel:t4", Result: Result{Tor: true, IP: "1.1.1.1", IsTor: true}},
		{Route: "tunnel:t5", Result: Result{Tor: true, IPErr: "x"}},
		// the IP service failed but check.torproject.org came through Tor: Tor works
		{Route: "tunnel:t6", Result: Result{Tor: true, IPErr: "x", IsTor: true}},
	}
	judge(rs)
	if rs[5].Detail != "x" {
		t.Errorf("blocked Tor: detail %q, want the IP error", rs[5].Detail)
	}
	want := []string{"ok", "ok", "ok", "warn", "leak", "blocked", "ok"}
	for i, w := range want {
		if rs[i].Verdict != w {
			t.Errorf("%s: got %s want %s", rs[i].Route, rs[i].Verdict, w)
		}
	}
}

func TestRunTor(t *testing.T) {
	ip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("2.2.2.2")) }))
	defer ip.Close()
	tor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"IsTor":true,"IP":"2.2.2.2"}`)) }))
	defer tor.Close()
	oi, oi6, ot := IPURL, IP6URL, TorURL
	IPURL, IP6URL, TorURL = ip.URL, "", tor.URL
	defer func() { IPURL, IP6URL, TorURL = oi, oi6, ot }()
	r := RunTor(context.Background())
	if !r.Tor || !r.IsTor || r.IP != "2.2.2.2" || r.Resolver != "" || r.DNSErr != "" {
		t.Fatalf("%+v", r)
	}
}

// DF7: IPv6 probe and DNS rating.
func TestJudgeIPv6AndResolver(t *testing.T) {
	direct := Result{IP: "198.51.100.7", IP6: "2001:db8:aa:1::7", Resolver: "198.51.100.53"}
	rs := []RouteResult{
		{Route: "direct", Result: direct},
		{Route: "block", Result: Result{IP6: "2001:db8:aa:1::7"}},
		{Route: "tunnel:v6leak", Result: Result{IP: "203.0.113.9", IP6: "2001:db8:aa:1::7", Resolver: "203.0.113.53"}},
		{Route: "tunnel:torv6", Result: Result{Tor: true, IP: "203.0.113.9", IsTor: true, IP6: "2001:db8:aa:1::7"}},
		{Route: "tunnel:isp-dns", Result: Result{IP: "203.0.113.9", Resolver: "198.51.100.54"}},
		{Route: "tunnel:isp-dns6", Result: Result{IP: "203.0.113.9", Resolver: "2001:db8:aa:2::1"}},
		{Route: "tunnel:own-dns", Result: Result{IP: "203.0.113.9", IP6: "2001:db8:bb::9", Resolver: "203.0.113.53"}},
		{Route: "tunnel:google", Result: Result{IP: "203.0.113.9", Resolver: "172.253.5.1"}},
		{Route: "tunnel:no-v6", Result: Result{IP: "203.0.113.9", IP6Err: "network is unreachable", Resolver: "192.0.2.1"}},
	}
	judge(rs)
	want := []string{"ok", "leak", "leak", "leak", "warn", "warn", "ok", "ok", "ok"}
	for i, w := range want {
		if rs[i].Verdict != w {
			t.Errorf("%s: got %s (%s) want %s", rs[i].Route, rs[i].Verdict, rs[i].Note, w)
		}
	}
	if rs[6].Note != "DNS: the tunnel provider's own resolver" || !strings.HasPrefix(rs[7].Note, "DNS: Google") || rs[8].Note != "" {
		t.Errorf("notes: %q / %q / %q", rs[6].Note, rs[7].Note, rs[8].Note)
	}
	// the direct resolver is Google: a tunnel on a neighbouring Google
	// address is not the user's provider
	g := []RouteResult{
		{Route: "direct", Result: Result{IP: "198.51.100.7", Resolver: "172.253.5.1"}},
		{Route: "tunnel:g", Result: Result{IP: "203.0.113.9", Resolver: "172.253.5.2"}},
	}
	judge(g)
	if g[1].Verdict != "ok" {
		t.Errorf("Google neighbour: %s %s", g[1].Verdict, g[1].Note)
	}
}

func TestRunIPv6(t *testing.T) {
	v4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("192.0.2.1")) }))
	defer v4.Close()
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("2001:db8::1")) }))
	defer v6.Close()
	oi, oi6 := IPURL, IP6URL
	defer func() { IPURL, IP6URL = oi, oi6 }()
	IPURL, IP6URL = v4.URL, v6.URL
	r := RunWithTimeout(context.Background(), nil, nil, 2*time.Second)
	if r.IP != "192.0.2.1" || r.IP6 != "2001:db8::1" || r.IP6Err != "" {
		t.Fatalf("%+v", r)
	}
	// a service that answers IPv4 on the IPv6 URL: no IPv6
	IP6URL = v4.URL
	if r := RunWithTimeout(context.Background(), nil, nil, 2*time.Second); r.IP6 != "" || r.IP6Err == "" {
		t.Fatalf("v4 answer on the v6 URL: %+v", r)
	}
}
