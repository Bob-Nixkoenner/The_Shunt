package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/config"
	"github.com/Bob-Nixkoenner/the_shunt/internal/dnsproxy"
	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tunnel"
	"github.com/miekg/dns"
)

type healthDev struct{ tx atomic.Int64 }

func (*healthDev) DriverName() string                    { return "fake" }
func (*healthDev) Down()                                 {}
func (*healthDev) Alive() bool                           { return true }
func (*healthDev) Reresolve(time.Time) ([]string, error) { return nil, nil }
func (*healthDev) Err() string                           { return "" }
func (h *healthDev) Status() ([]tunnel.PeerStatus, error) {
	return []tunnel.PeerStatus{{LastHandshake: time.Now(), RxBytes: h.tx.Load(), TxBytes: h.tx.Add(100)}}, nil
}

type healthUp struct{ fail atomic.Bool }

func (u *healthUp) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	time.Sleep(2 * time.Millisecond)
	if u.fail.Load() {
		return nil, errors.New("timeout")
	}
	return new(dns.Msg), nil
}
func (*healthUp) String() string { return "fake" }

// blockedDev is a WireGuard tunnel that sends and never hears anything.
type blockedDev struct {
	healthDev
	hs time.Time
}

func (h *blockedDev) Status() ([]tunnel.PeerStatus, error) {
	return []tunnel.PeerStatus{{TxBytes: h.tx.Add(148), LastHandshake: h.hs}}, nil
}

// "This network may block WireGuard" needs a WireGuard tunnel that tries in
// vain and a working direct route.
func TestMaybeBlocked(t *testing.T) {
	for name, c := range map[string]struct {
		tun    config.Tunnel
		direct []dnsproxy.Upstream
		fail   bool
		other  time.Time // handshake of a second tunnel
		want   bool
	}{
		"blocked":         {direct: []dnsproxy.Upstream{&healthUp{}}, want: true},
		"network down":    {direct: []dnsproxy.Upstream{&healthUp{}}, fail: true},
		"no direct DNS":   {},
		"second hop":      {tun: config.Tunnel{Via: "tunnel:o"}, direct: []dnsproxy.Upstream{&healthUp{}}},
		"over one link":   {tun: config.Tunnel{Via: "link:wifi"}, direct: []dnsproxy.Upstream{&healthUp{}}, want: true},
		"openvpn":         {tun: config.Tunnel{Driver: "openvpn"}, direct: []dnsproxy.Upstream{&healthUp{}}},
		"another one up":  {direct: []dnsproxy.Upstream{&healthUp{}}, other: time.Now()},
		"another one old": {direct: []dnsproxy.Upstream{&healthUp{}}, other: time.Now().Add(-time.Hour), want: true},
	} {
		if c.fail {
			c.direct[0].(*healthUp).fail.Store(true)
		}
		m := &health.Monitor{}
		m.Observe(time.Time{}, 0, 0, time.Now().Add(-2*time.Minute)) // trying for 2 minutes
		d := &Daemon{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ConfigPath: filepath.Join(t.TempDir(), "shunt.toml"),
			cfg:     &config.Config{Tunnels: map[string]config.Tunnel{"t": c.tun, "o": {}}},
			tunnels: map[string]tunnel.Device{"t": &blockedDev{}, "o": &blockedDev{hs: c.other}},
			health:  map[string]*health.Monitor{"t": m},
			dnsUps:  dnsproxy.RouteUpstreams{"direct": c.direct}}
		d.checkHealth()
		if r := d.healthReport("t"); r == nil || r.MaybeBlocked != c.want {
			t.Errorf("%s: %+v, want %v", name, r, c.want)
		}
	}
}

func TestCheckHealth(t *testing.T) {
	up := &healthUp{}
	d := &Daemon{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ConfigPath: filepath.Join(t.TempDir(), "shunt.toml"),
		tunnels: map[string]tunnel.Device{"t": &healthDev{}},
		dnsUps:  dnsproxy.RouteUpstreams{"tunnel:t": {up}}}
	d.checkHealth()
	d.checkHealth()
	r := d.healthReport("t")
	if r == nil || r.State != "ok" || r.LatencyMs < 1 {
		t.Fatalf("working tunnel: %+v", r)
	}
	if tr := d.book.Summaries(time.Now())["t"]; tr.Month.TX != 100 { // 2 observations: one step of 100
		t.Errorf("traffic: %+v", tr)
	}
	up.fail.Store(true)
	d.checkHealth()
	d.checkHealth()
	if r := d.healthReport("t"); r.State != "stale" || r.Loss == 0 {
		t.Fatalf("failing probes: %+v", r)
	}
	delete(d.tunnels, "t")
	d.checkHealth()
	if d.healthReport("t") != nil {
		t.Fatal("removed tunnel still has a monitor")
	}
}
