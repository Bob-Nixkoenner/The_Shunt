package splitstack

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/disguise"
	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
	"golang.zx2c4.com/wireguard/conn"
)

// wrapBind puts something around a tunnel's Bind (nil: nothing); it gets the
// parsed file and the tunnel's MTU.
type wrapBind func(b conn.Bind, c *wgconf.Config, mtu int) conn.Bind

// disguise gives the wrapper for a tunnel with tunnelConf.Disguise: filler
// packets before each handshake (package disguise).
func (e *Engine) disguise(name string, on bool) wrapBind {
	if !on {
		return nil
	}
	return func(b conn.Bind, c *wgconf.Config, mtu int) conn.Bind {
		p, notes := disguise.For(c, mtu)
		if len(notes) > 0 {
			e.logf("tunnel %s: disguise: %s", name, strings.Join(notes, "; "))
		}
		return disguise.Wrap(b, p)
	}
}

// noteNetwork finds out for a tunnel that tries in vain whether the network
// works at all: only then is "this network may block WireGuard" worth saying
// (health.Report.MaybeBlocked). It asks the DNS server of the direct route,
// at most once per health round, and not in panic mode.
func (e *Engine) noteNetwork(ctx context.Context, t *wgTunnel, now time.Time) {
	if !t.mon.Silent(now) {
		return
	}
	if t.viaName != "" || e.ov.Panicking() || e.wireGuardWorks(now) {
		t.mon.NetworkWorks(false, now) // the carrier's or nobody's fault
		return
	}
	_, err := health.DNSProbe(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return e.o.DialDirect(ctx, network, addr)
	}, e.directDNS())
	t.mon.NetworkWorks(err == nil, time.Now())
}

// wireGuardWorks: another WireGuard tunnel over the network itself has a
// current handshake, so the network lets WireGuard through.
func (e *Engine) wireGuardWorks(now time.Time) bool {
	for _, t := range e.allTunnels() {
		if t.dev == nil || t.viaName != "" {
			continue
		}
		if hs := t.status().Handshake; hs > 0 && now.Sub(time.Unix(hs, 0)) < health.HandshakeFresh {
			return true
		}
	}
	return false
}
