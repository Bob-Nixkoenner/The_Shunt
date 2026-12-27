package splitstack

import (
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// flood writes into the tunnel's netstack from several connections, like
// flows that are still busy while the tunnel is closed under them. It returns
// once packets flow; wait ends when every writer has got an error.
func flood(t *testing.T, wt *wgTunnel) (wait func()) {
	t.Helper()
	var wg, started sync.WaitGroup
	for i := range 8 {
		c, err := wt.net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(netip.MustParseAddr("10.9.0.1"), uint16(4000+i)))
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		started.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			b := make([]byte, 1000)
			for n := 0; ; n++ {
				if n == 5 {
					started.Done()
				}
				if _, err := c.Write(b); err != nil && n >= 5 {
					return
				}
			}
		}()
	}
	started.Wait()
	return wg.Wait
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s took longer than %s", what, d)
	}
}

// A tunnel goes to sleep while connections still write into its netstack:
// this ended the whole process ("panic: send on closed channel").
func TestSleepWhileFlowsWrite(t *testing.T) {
	conf := wgDNSServer(t, 1, "DNS = 10.9.0.1\n")
	e, _ := startWith(t, Options{HealthEvery: time.Hour}, map[string]any{
		"tunnels":   []map[string]string{{"name": "a", "conf": conf}},
		"default":   "tunnel:a",
		"on_demand": true,
	})
	before := runtime.NumGoroutine()
	for range 50 {
		wt := e.wake("a")
		if wt == nil || wt.dormant {
			t.Fatal("tunnel does not wake")
		}
		wait := flood(t, wt)
		wt.lastUse.Store(0)
		within(t, 2*time.Second, "going to sleep", func() { e.sleepIdle(time.Now()) })
		if up, idle := tunnelState(e, "a"); up || !idle {
			t.Fatalf("not asleep: up=%v idle=%v", up, idle)
		}
		within(t, 2*time.Second, "the writers' end", wait)
	}
	n := 0
	for range 100 { // goroutines of the last tunnels may still be ending
		if n = runtime.NumGoroutine(); n <= before+5 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("%d goroutines, %d before the tunnel slept 50 times", n, before)
}

// The same when the engine stops, with a tunnel inside another one: the
// inner tunnel sends into the carrier's netstack, whichever closes first.
func TestStopWhileFlowsWrite(t *testing.T) {
	for range 10 {
		outerConf := wgDNSServer(t, 1, "")
		outer, err := newWGTunnel(t.Context(), "outer", outerConf, nil, conn.NewDefaultBind(), nil, 1280, nil)
		if err != nil {
			t.Fatal(err)
		}
		e := &Engine{tunnels: map[string]*wgTunnel{"outer": outer}}
		inner, err := e.newWGVia(t.Context(), tunnelConf{Name: "inner", Conf: wgDNSServer(t, 2, ""), Via: "outer"}, 1280)
		if err != nil {
			t.Fatal(err)
		}
		e.setTunnel("inner", inner)
		w1, w2 := flood(t, outer), flood(t, inner)
		within(t, 2*time.Second, "closing the tunnels", e.closeTunnels)
		within(t, 2*time.Second, "the writers' end", func() { w1(); w2() })
	}
}
