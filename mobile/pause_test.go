//go:build linux

package mobile

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A socket for one network is handed to the platform before it connects; when
// the platform cannot bind it, nothing is sent.
func TestDialOn(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{}, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	p := &fakePlatform{}
	c, err := dialOn(p)(context.Background(), 7, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	<-accepted
	if p.bound.Load() != 7 {
		t.Errorf("bound to %d", p.bound.Load())
	}
	p.gone.Store(true)
	if c, err := dialOn(p)(context.Background(), 7, "tcp", l.Addr().String()); err == nil {
		c.Close()
		t.Error("dialled although the network is gone")
	}
	select {
	case <-accepted:
		t.Error("a connection arrived")
	case <-time.After(100 * time.Millisecond):
	}
}

// Through the real TUN path: in the Wi-Fi where "home" is not needed, an app
// on it goes out on a socket of that Wi-Fi; away from it through the tunnel.
func TestPauseInWiFi(t *testing.T) {
	b, _ := json.Marshal(map[string]any{"tunnels": twoTunnels(t), "default": "tunnel:home",
		"pause": []map[string]any{{"tunnel": "home", "check": "name", "wifi": []map[string]any{{"ssid": "0123456789ab"}}}}})
	fds, _ := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	p := &fakePlatform{}
	p.gone.Store(true) // this test sends nothing past the tunnel
	p.uid.Store(10001)
	e, err := Start(fds[0], string(b), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	app := appStack(t, fds[1])
	echo := netip.AddrPortFrom(serverIP, 80)
	state := func() string {
		var st struct {
			Tunnels []struct {
				Name  string
				Pause *struct{ State string }
			}
		}
		json.Unmarshal([]byte(e.Status()), &st)
		for _, x := range st.Tunnels {
			if x.Name == "home" && x.Pause != nil {
				return x.Pause.State
			}
		}
		return ""
	}
	e.SetNetworkInfo(1, "mobile", "", "")
	if err := echoTCP(app, echo); err != nil || state() != "elsewhere" {
		t.Fatalf("mobile: %v, state %q", err, state())
	}
	e.SetNetworkInfo(7, "wifi", "0123456789ab", "")
	for end := time.Now().Add(5 * time.Second); state() != "paused" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if err := echoTCP(app, echo); err == nil || p.bound.Load() != 7 || state() != "paused" {
		t.Errorf("home: %v, socket for network %d, state %q", err, p.bound.Load(), state())
	}
	e.NetworkLost(7)
	if err := echoTCP(app, echo); err != nil {
		t.Errorf("left: %v", err)
	}
}
