package daemon

import (
	"net/netip"
	"testing"

	"github.com/Bob-Nixkoenner/the_shunt/internal/api"
)

func TestReachableFromInternet(t *testing.T) {
	all := api.OpenPort{Reach: "all", Exposed: true}
	all6only := api.OpenPort{Reach: "all", Exposed: true, V6Only: true}
	lan := api.OpenPort{Reach: "iface", Exposed: true}
	any4 := netip.MustParseAddr("0.0.0.0")
	any6 := netip.MustParseAddr("::")
	priv := netip.MustParseAddr("192.168.1.5")
	pub := netip.MustParseAddr("203.0.113.5")
	pub6 := netip.MustParseAddr("2001:db8::5")
	cases := []struct {
		name       string
		p          api.OpenPort
		a          netip.Addr
		pub4, pub6 bool
		want       bool
	}{
		{"0.0.0.0 behind NAT (EP2: was internet when inbound open)", all, any4, false, false, false},
		{"0.0.0.0, public IPv4", all, any4, true, false, true},
		{"0.0.0.0, only a global IPv6 (EP2)", all, any4, false, true, false},
		{":: dual-stack, only public IPv4", all, any6, true, false, true},
		{":: v6only, only public IPv4", all6only, any6, true, false, false},
		{":: global IPv6", all, any6, false, true, true},
		{"blocked by the firewall", api.OpenPort{Reach: "all", Exposed: true, Blocked: true}, any4, true, true, false},
		{"lan only", api.OpenPort{Reach: "all", Exposed: true, LANOnly: true}, any4, true, true, false},
		{"private address only, public net", lan, priv, true, true, false},
		{"bound to the public address", lan, pub, false, false, true},
		{"bound to a global IPv6", lan, pub6, false, false, true},
		{"localhost", api.OpenPort{Reach: "localhost"}, any4, true, true, false},
	}
	for _, c := range cases {
		if got := reachableFromInternet(c.p, c.a, c.pub4, c.pub6); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
