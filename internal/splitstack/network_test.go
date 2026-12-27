package splitstack

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
)

// A profile with gateway_mac matches only with that router (any case); one
// without it ignores the MAC, as before (Android never knows it).
func TestMatchNetworkGatewayMAC(t *testing.T) {
	ns := []networkConf{
		{Name: "home", GatewayMAC: []string{"AA:BB:CC:00:11:22"}},
		{Name: "cafe", SSID: []string{"Cafe"}},
		{Name: "cable", Link: "ethernet"},
	}
	for _, c := range []struct{ link, ssid, mac, want string }{
		{"ethernet", "", "aa:bb:cc:00:11:22", "home"},
		{"wifi", "Cafe", "aa:bb:cc:00:11:22", "home"},
		{"ethernet", "", "02:00:00:00:00:01", "cable"},
		{"ethernet", "", "", "cable"},
		{"wifi", "Cafe", "", "cafe"},
		{"wifi", "Other", "02:00:00:00:00:01", ""},
	} {
		got := ""
		if n := matchNetwork(ns, c.link, c.ssid, c.mac); n != nil {
			got = n.Name
		}
		if got != c.want {
			t.Errorf("%s %q %q: got %q, want %q", c.link, c.ssid, c.mac, got, c.want)
		}
	}
}

// A network change comes from the platform's callback while the health loop
// and new connections swap tunnel slots (on demand): the map must not be read
// without its lock ("concurrent map iteration and map write" ends the process,
// and with it the VPN). The tunnel is closed under its hands too, by the
// health loop as in real life.
func TestNetworkChangedWhileTunnelsSwap(t *testing.T) {
	setFor(t, &idleAfter, 0)
	conf := wgDNSServer(t, 1, "DNS = 10.9.0.1\n")
	appDev, _, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	defer appDev.Close()
	defer stop()
	cfg, _ := json.Marshal(map[string]any{
		"tunnels":   []map[string]string{{"name": "a", "conf": conf}},
		"default":   "tunnel:a",
		"on_demand": true,
	})
	e, err := New(Options{Link: link, HealthEvery: time.Millisecond}, string(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			e.wake("a")
			for j := range 200 {
				e.setTunnel(fmt.Sprint("x", j), dormantTunnel("x", "", false))
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			e.NetworkChanged()
			e.Resumed()
		}
	}
}
