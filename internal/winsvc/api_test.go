package winsvc

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/api"
	"github.com/Bob-Nixkoenner/the_shunt/internal/probe"
	"github.com/Bob-Nixkoenner/the_shunt/internal/stats"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tunnel"
)

type fakeCore struct {
	panic bool
	pass  time.Duration
}

func (f *fakeCore) Status() string {
	return `{"tunnels":[{"name":"home","type":"wireguard","up":true,"handshake":1700000000,"rx":10,"tx":20,"health":{"state":"ok","handshake_age":5}},{"name":"work","type":"openvpn","via":"home","up":false,"error":"no route","handshake":0,"rx":0,"tx":0,"health":{"state":"down","handshake_age":-1}}],"override":{"panic":true,"pass_left":90},"network":"Büro"}`
}
func (f *fakeCore) History(rng string) string {
	return `{"range":"` + rng + `","from":0,"step":300,"points":[],"tunnels":{},"rx":1,"tx":2,"dns":3,"dns_today":3,"dns_month":3}`
}
func (f *fakeCore) SetPanic(on bool) { f.panic = on }
func (f *fakeCore) ProbeRoute(_ context.Context, route string) ([]byte, error) {
	if route == "nope" {
		return nil, errors.New("unknown route")
	}
	return []byte(`{"ip":"192.0.2.7","resolver":"192.0.2.8"}`), nil
}
func (f *fakeCore) Pass(d time.Duration) time.Time {
	f.pass = d
	return time.Unix(1700000600, 0)
}

func TestAPIOverSocket(t *testing.T) {
	core := &fakeCore{}
	reloaded := 0
	s := &Server{Core: core, Version: "t1",
		Identify: func(net.Conn) *Caller { return &Caller{PID: 1, Manage: true} },
		Reload:   func() error { reloaded++; return nil },
		Config: func() (string, map[string]string) {
			return "tunnel:home", map[string]string{`c:\a\b.exe`: "direct", `c:\a\a.exe`: "block"}
		}}
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go s.Serve(l)

	c := api.NewClient(sock)
	var st api.Status
	if err := c.Do("GET", "/v1/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if st.DefaultRoute != "tunnel:home" || !st.Panic || st.PassLeft != 90 || st.Version != "t1" || st.Network != "Büro" {
		t.Fatalf("status: %+v", st)
	}
	if len(st.Tunnels) != 2 || !st.Tunnels[0].Up || st.Tunnels[0].Peers[0].RxBytes != 10 || st.Tunnels[1].Via != "home" || st.Tunnels[1].Error != "no route" {
		t.Fatalf("tunnels: %+v", st.Tunnels)
	}
	if got := st.Routes; len(got) != 4 || got[3] != "tunnel:work" {
		t.Fatalf("routes: %v", got)
	}
	if len(st.Rules) != 2 || st.Rules[0] != `c:\a\a.exe -> block` {
		t.Fatalf("rules: %v", st.Rules)
	}

	var h stats.History
	if err := c.Do("GET", "/v1/history?range=7d", nil, &h); err != nil || h.Range != "7d" || h.DNSMonth != 3 {
		t.Fatalf("history: %v %+v", err, h)
	}
	if err := c.Do("POST", "/v1/panic", api.PanicRequest{On: true}, nil); err != nil || !core.panic {
		t.Fatalf("panic: %v %v", err, core.panic)
	}
	if err := c.Do("POST", "/v1/pass", api.PassRequest{Minutes: 5}, nil); err != nil || core.pass != 5*time.Minute {
		t.Fatalf("pass: %v %v", err, core.pass)
	}
	if err := c.Do("POST", "/v1/pass", api.PassRequest{Minutes: 99}, nil); err == nil {
		t.Fatal("99 minutes accepted")
	}
	if err := c.Do("POST", "/v1/reload", nil, nil); err != nil || reloaded != 1 {
		t.Fatalf("reload: %v %d", err, reloaded)
	}
	var pr probe.Result
	if err := c.Do("POST", "/v1/probe", api.ProbeRequest{Route: "direct"}, &pr); err != nil || pr.IP != "192.0.2.7" {
		t.Fatalf("probe: %v %+v", err, pr)
	}
	if err := c.Do("POST", "/v1/probe", api.ProbeRequest{Route: "nope"}, nil); err == nil {
		t.Fatal("unknown route probed")
	}
	if st.Platform != "windows" {
		t.Fatalf("platform %q", st.Platform)
	}
	if err := c.Do("POST", "/v1/restart", nil, nil); err == nil {
		t.Fatal("restart without handler should fail")
	}
}

type profileCore struct{ fakeCore }

func (profileCore) Status() string {
	return `{"tunnels":[],"override":{},"network":"home","default":"direct"}`
}

// On a network profile the status shows the profile's default route, not
// daemon.default_route.
func TestStatusProfileDefault(t *testing.T) {
	cfg := func() (string, map[string]string) { return "tunnel:home", nil }
	st, err := (&Server{Core: &profileCore{}, Config: cfg}).Status()
	if err != nil || st.DefaultRoute != "direct" || st.Network != "home" {
		t.Fatalf("with profile: %+v %v", st, err)
	}
	st, _ = (&Server{Core: &fakeCore{}, Config: cfg}).Status()
	if st.DefaultRoute != "tunnel:home" {
		t.Fatalf("without engine default: %q", st.DefaultRoute)
	}
}

type blockedCore struct{ fakeCore }

func (blockedCore) Status() string {
	return `{"tunnels":[{"name":"t","type":"wireguard","up":true,"tx":148,"health":{"state":"nohandshake","handshake_age":-1,"maybe_blocked":true}}],"override":{}}`
}

// The hint about a network that may block WireGuard is a notice; the
// service's own warnings stay visible next to it.
func TestStatusMaybeBlocked(t *testing.T) {
	s := &Server{Core: &blockedCore{}, Warnings: func() []string { return []string{"clock is off"} }}
	st, err := s.Status()
	if err != nil || len(st.Notices) != 2 || st.Notices[1].ID != "wg.blocked" || len(st.Warnings) != 2 || st.Notices[0].Text() != "clock is off" {
		t.Fatalf("%v %+v %v", err, st.Notices, st.Warnings)
	}
	s.Core = &fakeCore{}
	if st, _ = s.Status(); len(st.Notices) != 0 || len(st.Warnings) != 1 {
		t.Fatalf("without the hint: %+v %v", st.Notices, st.Warnings)
	}
}

type torCore struct{ fakeCore }

func (torCore) Status() string {
	return `{"tunnels":[{"name":"tor","type":"tor","up":true,"rx":5,"tx":6,"health":{"state":"ok","handshake_age":-1}}],"override":{}}`
}

// A Tor tunnel reports tor's progress (no handshake): starting until 100 %,
// and only then healthy, although its SOCKS port answers from the start.
func TestStatusTorBootstrap(t *testing.T) {
	for _, c := range []struct {
		progress int
		has      bool
		want     int
		health   string
	}{{40, true, 40, "unknown"}, {100, true, 100, "ok"}, {0, false, 1, "unknown"}} {
		tp := &fakeTor{progress: c.progress}
		s := &Server{Core: &torCore{}, Tor: func(string) TorProc {
			if !c.has {
				return nil
			}
			return tp
		}}
		st, err := s.Status()
		if err != nil || len(st.Tunnels) != 1 {
			t.Fatal(st, err)
		}
		ts := st.Tunnels[0]
		if ts.Bootstrap == nil || *ts.Bootstrap != c.want || ts.Health.State != c.health || len(ts.Peers) != 1 || ts.Peers[0].RxBytes != 5 {
			t.Errorf("progress %d: %+v %+v", c.progress, ts, ts.Health)
		}
		if starting := strings.Contains(ts.Error, "starting"); starting != (c.want < 100) {
			t.Errorf("progress %d: error %q", c.progress, ts.Error)
		}
	}
	// exit shown once connected
	tp := &fakeTor{progress: 100}
	st0, _ := (&Server{Core: &torCore{}, Tor: func(string) TorProc { return tp }}).Status()
	if c := st0.Tunnels[0].Circuit; c == nil || c.IP != "198.51.100.9" {
		t.Errorf("circuit: %+v", c)
	}
	// WireGuard keeps its handshake view
	st, _ := (&Server{Core: &fakeCore{}}).Status()
	if st.Tunnels[0].Bootstrap != nil {
		t.Error("wireguard got a bootstrap")
	}
}

type fakeTor struct {
	progress int
	newnym   int
}

func (f *fakeTor) Bootstrap() int { return f.progress }
func (f *fakeTor) Circuit() *tunnel.TorCircuit {
	return &tunnel.TorCircuit{Hops: 3, Country: "de", IP: "198.51.100.9"}
}
func (f *fakeTor) NewIdentity() error { f.newnym++; return nil }

// "New identity" reaches tor.exe on Windows; an unknown tunnel is refused.
func TestNewnymWindows(t *testing.T) {
	tp := &fakeTor{progress: 100}
	s := &Server{Core: &fakeCore{}, Tor: func(n string) TorProc {
		if n != "tor" {
			return nil
		}
		return tp
	}}
	for _, c := range []struct {
		name string
		code int
	}{{"tor", 204}, {"home", 422}} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/v1/tunnels/"+c.name+"/newnym", nil))
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	if tp.newnym != 1 {
		t.Errorf("newnym calls: %d", tp.newnym)
	}
}
