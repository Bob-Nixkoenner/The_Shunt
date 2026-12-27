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

// The network as the phone reports it: a server inside the Wi-Fi's own
// networks is asked, on a socket of that Wi-Fi; elsewhere nobody is. Without
// an answer the app stays in the tunnel. (With one: internal/splitstack.)
func TestPauseInWiFi(t *testing.T) {
	tunnels := twoTunnels(t)
	const ep = "192.168.178.2:51820"
	b, _ := json.Marshal(map[string]any{"tunnels": tunnels, "default": "tunnel:home",
		"pause": []map[string]any{{"tunnel": "home", "endpoint": ep}}})
	fds, _ := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	p := &fakePlatform{}
	p.gone.Store(true) // this test sends nothing to a real 192.168.178.2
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
	test := func(ep string) string {
		var r struct{ State string }
		json.Unmarshal([]byte(e.CheckHome("home", tunnels[0]["conf"], ep)), &r)
		return r.State
	}
	e.SetNetworkInfo(1, "mobile", "", "192.168.178.0/24", "a")
	if err := echoTCP(app, echo); err != nil || state() != "elsewhere" || test(ep) != "elsewhere" {
		t.Fatalf("mobile: %v, state %q", err, state())
	}
	e.SetNetworkInfo(7, "wifi", "", "0.0.0.0/0 192.168.1.0/24 nonsense", "b") // a default route says nothing about home
	if s := state(); s != "other_net" || p.bound.Load() != 0 {
		t.Errorf("another Wi-Fi: state %q, socket for network %d", s, p.bound.Load())
	}
	e.SetNetworkInfo(8, "wifi", "", "192.168.178.0/24 fd00::/64", "c")
	for end := time.Now().Add(5 * time.Second); state() == "checking" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if err := echoTCP(app, echo); err != nil || p.bound.Load() != 8 || state() != "no_answer" || test(ep) != "no_answer" {
		t.Errorf("no answer: %v, socket for network %d, state %q", err, p.bound.Load(), state())
	}
	if s := test("home.example:51820"); s != "bad_endpoint" {
		t.Errorf("a name as address: %q", s)
	}
}
