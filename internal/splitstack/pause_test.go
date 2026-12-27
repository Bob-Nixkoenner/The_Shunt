package splitstack

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	labBox = "192.168.178.20:80"
	labWeb = "192.0.2.1:80"
	homeEP = "192.168.178.2:51820"
	homeID = int64(7)
)

var homeWiFi = NetInfo{ID: homeID, Link: "wifi", SSID: "home-wifi", BSSID: "ap1"}

// pauseLab: "home" is not needed in home-wifi; "work" is another tunnel.
func pauseLab(t *testing.T, more map[string]any, maxRTT ...time.Duration) (l *routeLab, home, work labServer, cfg func(...map[string]any) string) {
	t.Helper()
	setFor(t, &proofMaxRTT, 5*time.Second) // busy test machines
	if len(maxRTT) > 0 {
		proofMaxRTT = maxRTT[0]
	}
	setFor(t, &proofWait, 300*time.Millisecond)
	setFor(t, &pauseRetryMin, 100*time.Millisecond)
	setFor(t, &pauseRetryMax, 200*time.Millisecond)
	home, work = newLabServer(t, "home", 1), newLabServer(t, "work", 2)
	cfg = func(ms ...map[string]any) string {
		m := map[string]any{"tunnels": []map[string]string{{"name": "home", "conf": home.conf}, {"name": "work", "conf": work.conf}},
			"default": "tunnel:home", "direct_dns": "192.0.2.53",
			"pause": []map[string]any{{"tunnel": "home", "check": "handshake", "endpoint": homeEP, "dns": "192.168.178.3",
				"wifi": []map[string]any{{"ssid": "home-wifi"}}}}}
		for _, x := range append([]map[string]any{more}, ms...) {
			for k, v := range x {
				m[k] = v
			}
		}
		return js(m)
	}
	l = newRouteLab(t, cfg())
	return l, home, work, cfg
}

func (l *routeLab) at(addr, really string) { l.mu.Lock(); l.lan[addr] = really; l.mu.Unlock() }

func (l *routeLab) pauseState(tunnel string) pauseStatus {
	var st status
	json.Unmarshal([]byte(l.e.Status()), &st)
	for _, t := range st.Tunnels {
		if t.Name == tunnel && t.Pause != nil {
			return *t.Pause
		}
	}
	return pauseStatus{}
}

func (l *routeLab) waitState(want string) {
	l.t.Helper()
	got := ""
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if got = l.pauseState("home").State; got == want {
			return
		}
	}
	l.t.Fatalf("pause state %q, want %q", got, want)
}

func (l *routeLab) lookup() string {
	l.t.Helper()
	s, err := resolve(l.apps, "x.test.")
	if err != nil {
		return err.Error()
	}
	return s
}

// At home everything that is routed to the home tunnel goes direct, on that
// Wi-Fi only; other tunnels stay. Away from home it is back at once.
func TestPauseAndReturn(t *testing.T) {
	l, home, _, _ := pauseLab(t, map[string]any{
		"apps":  map[string]string{"dir": "direct", "work": "tunnel:work", "stop": "block"},
		"rules": []map[string]any{{"cidr": []string{"192.168.178.0/24"}, "route": "tunnel:home", "keep_block": true}}})
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	l.waitState("elsewhere")
	def := l.want("mobile, default route", labWeb, "home")
	rule := l.as("dir").want("mobile, destination rule", labBox, "home")
	work := l.as("work").want("mobile, other tunnel", labWeb, "work")
	if got := l.as("app").lookup(); got != "192.0.2.1" {
		t.Errorf("name on mobile data: %s", got)
	}
	if out := l.direct(); len(out) != 0 {
		t.Errorf("went out directly: %q", out)
	}

	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("paused")
	l.cutSoon("home, default route", def)
	l.cutSoon("home, destination rule", rule)
	l.stays("home, other tunnel", work)
	def = l.want("home, default route", labWeb, "direct")
	rule = l.as("dir").want("home, destination rule", labBox, "direct")
	l.as("stop").want("home, blocked app", labBox, "refused")
	l.as("work").want("home, other tunnel", labWeb, "work")
	if out, want := l.direct(), []string{"net7 tcp " + labWeb, "net7 tcp " + labBox}; !slices.Equal(out, want) {
		t.Errorf("went out %q, want %q", out, want)
	}
	if got := l.as("app").lookup(); got != "192.0.2.9" {
		t.Errorf("name at home: %s", got)
	}
	if out := l.direct(); !slices.Equal(out, []string{"net7 udp 192.168.178.3:53"}) {
		t.Errorf("DNS at home went to %q", out)
	}

	// panic wins, also here
	l.e.SetPanic(true)
	l.want("home, panic", labWeb, "refused")
	l.e.SetPanic(false)
	l.cutSoon("home, panic", def)
	def = l.want("home, after panic", labWeb, "direct")
	l.direct()

	l.e.NetworkLost(3) // some other network
	l.stays("another network lost", def)
	l.e.NetworkLost(homeID)
	l.cutSoon("left, default route", def)
	l.cutSoon("left, destination rule", rule)
	l.want("left", labWeb, "home")
	l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	l.want("mobile again", labWeb, "home")
	if got := l.lookup(); got != "192.0.2.1" {
		t.Errorf("name on mobile data: %s", got)
	}
	if out := l.direct(); len(out) != 0 {
		t.Errorf("after leaving, went out directly: %q", out)
	}

	h2 := homeWiFi
	h2.ID = 8
	l.e.SetNetworkInfo(h2)
	l.waitState("paused")
	l.want("home again", labWeb, "direct")
}

// A Wi-Fi with the right name where the tunnel's server does not answer:
// nobody there, somebody with another key, somebody who passes the packets on
// over a slow line. The tunnel stays on, and pauses once the server answers.
func TestPauseFakeWiFi(t *testing.T) {
	l, home, work, _ := pauseLab(t, nil)
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for _, really := range []string{silent.LocalAddr().String(), work.addr} {
		l.at(homeEP, really)
		n := homeWiFi
		n.ID++
		homeWiFiID := n.ID
		l.e.SetNetworkInfo(n)
		l.waitState("no_answer")
		l.want("fake Wi-Fi", labWeb, "home")
		if out := l.direct(); len(out) != 0 {
			t.Errorf("net %d: went out directly: %q", homeWiFiID, out)
		}
		l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	}

	// other reasons to stay on the tunnel
	l.at(homeEP, home.addr)
	for state, n := range map[string]NetInfo{
		"no_name":     {ID: 9, Link: "wifi"},
		"unsupported": {Link: "wifi", SSID: "home-wifi"},
		"elsewhere":   {ID: 9, Link: "wifi", SSID: "cafe"},
	} {
		l.e.SetNetworkInfo(n)
		l.waitState(state)
		l.want(state, labWeb, "home")
	}
	if out := l.direct(); len(out) != 0 {
		t.Errorf("went out directly: %q", out)
	}

	l.at(homeEP, silent.LocalAddr().String())
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("no_answer")
	l.at(homeEP, home.addr)
	l.waitState("paused") // the server was only late (restarted)
	l.want("home after all", labWeb, "direct")
}

func TestPauseSlowAnswer(t *testing.T) {
	l, home, _, _ := pauseLab(t, nil, 60*time.Millisecond)
	// a fake Wi-Fi that passes the handshake on to the real server
	in, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := in.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := slices.Clone(buf[:n])
			go func() {
				up, err := net.Dial("udp", home.addr)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(msg)
				b := make([]byte, 2048)
				up.SetReadDeadline(time.Now().Add(time.Second))
				if n, err := up.Read(b); err == nil {
					time.Sleep(100 * time.Millisecond)
					in.WriteTo(b[:n], from)
				}
			}()
		}
	}()
	l.at(homeEP, in.LocalAddr().String())
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("slow")
	if ms := l.pauseState("home").MS; ms < 100 {
		t.Errorf("answer after %d ms", ms)
	}
	l.want("relayed", labWeb, "home")
	if out := l.direct(); len(out) != 0 {
		t.Errorf("went out directly: %q", out)
	}
}

// Connections opened all the time while the phone comes and goes, and the
// news about leaving come late: nothing ever goes out unbound, i.e. direct in
// another network than the checked one.
func TestPauseNoWindow(t *testing.T) {
	l, home, _, _ := pauseLab(t, nil)
	l.at(homeEP, home.addr)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				dctx, dc := context.WithTimeout(ctx, 2*time.Second)
				c, err := l.apps.DialContextTCPAddrPort(dctx, netip.MustParseAddrPort(labWeb))
				dc()
				if err == nil {
					c.SetReadDeadline(time.Now().Add(time.Second))
					c.Read(make([]byte, 16))
					c.Close()
				}
			}
		}()
	}
	bound := 0
	for i := int64(0); i < 6; i++ {
		n := homeWiFi
		n.ID = 100 + i
		l.e.SetNetworkInfo(n)
		l.waitState("paused")
		time.Sleep(50 * time.Millisecond)
		l.mu.Lock()
		l.gone[n.ID] = true // the Wi-Fi is gone, but nobody has told us yet
		l.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		if i%2 == 0 {
			l.e.NetworkLost(n.ID)
			time.Sleep(20 * time.Millisecond)
		}
		l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
		for _, o := range l.direct() {
			if !strings.HasPrefix(o, "net") {
				t.Errorf("round %d: %q went out past the tunnel", i, o)
			} else {
				bound++
			}
		}
		l.want("mobile", labWeb, "home")
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	if out := l.direct(); len(out) != 0 {
		t.Errorf("on mobile data: %q", out)
	}
	if bound == 0 {
		t.Error("the paused tunnel was never used directly: the test saw nothing")
	}
}

// Other access points: checked ones keep the pause when the phone moves
// between them, a new one is checked first. The name alone (check "name")
// works too, with or without a list of access points.
func TestPauseAccessPoints(t *testing.T) {
	l, home, _, cfg := pauseLab(t, nil)
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer silent.Close()
	ap := func(b string) NetInfo { n := homeWiFi; n.BSSID = b; return n }
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(ap("ap1"))
	l.waitState("paused")
	c := l.want("ap1", labWeb, "direct")
	l.e.SetNetworkInfo(ap("ap2"))
	l.cutSoon("a new access point", c)
	l.waitState("paused")
	c = l.want("ap2", labWeb, "direct")
	l.e.SetNetworkInfo(ap("ap1"))
	l.stays("back to a checked one", c)
	l.waitState("paused")
	l.at(homeEP, silent.LocalAddr().String())
	l.e.SetNetworkInfo(ap("evil"))
	l.cutSoon("fake access point", c)
	l.waitState("no_answer")
	l.want("fake access point", labWeb, "home")

	name := func(bssid ...string) string {
		w := map[string]any{"ssid": "home-wifi"}
		if len(bssid) > 0 {
			w["bssid"] = bssid
		}
		return cfg(map[string]any{"pause": []map[string]any{{"tunnel": "home", "check": "name", "wifi": []map[string]any{w}}}})
	}
	l.rules(name())
	l.waitState("paused")
	l.rules(name("AP1", "ap2"))
	l.waitState("other_ap")
	l.want("unknown access point", labWeb, "home")
	l.e.SetNetworkInfo(ap(""))
	l.waitState("no_name")
	l.e.SetNetworkInfo(ap("ap1"))
	l.waitState("paused")
	l.want("known access point", labWeb, "direct")
}

// The server stops answering while the tunnel is paused (another access
// point took over unnoticed): the tunnel comes back.
func TestPauseRecheck(t *testing.T) {
	setFor(t, &pauseRecheck, 100*time.Millisecond)
	l, home, work, _ := pauseLab(t, nil)
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("paused")
	c := l.want("home", labWeb, "direct")
	time.Sleep(400 * time.Millisecond)
	l.stays("checked again", c)
	l.at(homeEP, work.addr)
	l.waitState("no_answer")
	l.cutSoon("no answer any more", c)
	l.want("no answer any more", labWeb, "home")
}

// Rules changed while the VPN runs: a new pause takes hold, a removed one
// ends, and settings that have nothing to do with it cut nothing.
func TestPauseLiveChange(t *testing.T) {
	l, home, _, cfg := pauseLab(t, map[string]any{"pause": nil})
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(homeWiFi)
	c := l.want("no pause rule", labWeb, "home")
	on := map[string]any{"pause": []map[string]any{{"tunnel": "home", "check": "handshake", "endpoint": homeEP, "wifi": []map[string]any{{"ssid": "home-wifi"}}}}}
	l.rules(cfg(on))
	l.waitState("paused")
	l.cutSoon("pause added", c)
	c = l.want("pause added", labWeb, "direct")
	l.rules(cfg(on, map[string]any{"apps": map[string]string{"other": "block"}}))
	l.stays("another setting", c)
	l.rules(cfg())
	l.cutSoon("pause removed", c)
	l.want("pause removed", labWeb, "home")
	if err := l.e.SetRules(cfg(map[string]any{"pause": []map[string]any{{"tunnel": "nope", "check": "name", "wifi": []map[string]any{{"ssid": "x"}}}}})); err == nil {
		t.Error("pause for an unknown tunnel accepted")
	}
}

// link:wifi goes out on a socket of that Wi-Fi, and blocks from the moment
// the phone has left it.
func TestLinkRouteBound(t *testing.T) {
	l, _, _, _ := pauseLab(t, map[string]any{"default": "link:wifi"})
	l.e.SetNetworkInfo(NetInfo{ID: 5, Link: "wifi", SSID: "cafe"})
	c := l.want("on Wi-Fi", labWeb, "direct")
	if out := l.direct(); !slices.Equal(out, []string{"net5 tcp " + labWeb}) {
		t.Errorf("went out %q", out)
	}
	l.e.NetworkLost(5)
	l.cutSoon("Wi-Fi lost", c)
	l.want("Wi-Fi lost", labWeb, "refused")
	l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	l.want("mobile data", labWeb, "refused")
	if out := l.direct(); len(out) != 0 {
		t.Errorf("went out %q", out)
	}
}

// A paused tunnel sleeps, also with on demand off, and is awake again right
// after leaving; one that is not paused is not touched.
func TestPauseSleeps(t *testing.T) {
	for _, onDemand := range []bool{false, true} {
		t.Run(fmt.Sprint(onDemand), func(t *testing.T) {
			setFor(t, &idleAfter, 100*time.Millisecond)
			l, home, _, _ := pauseLab(t, map[string]any{"on_demand": onDemand})
			l.at(homeEP, home.addr)
			l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
			l.want("mobile", labWeb, "home")
			l.e.SetNetworkInfo(homeWiFi)
			l.waitState("paused")
			time.Sleep(200 * time.Millisecond)
			l.e.sleepIdle(time.Now())
			if up, idle := tunnelState(l.e, "home"); up || !idle {
				t.Errorf("on demand %v, paused: up=%v idle=%v, want asleep", onDemand, up, idle)
			}
			if up, _ := tunnelState(l.e, "work"); up == onDemand {
				t.Errorf("on demand %v: work up=%v", onDemand, up)
			}
			l.e.sleepIdle(time.Now())
			if up, _ := tunnelState(l.e, "home"); up {
				t.Errorf("on demand %v: woken while paused", onDemand)
			}
			l.e.NetworkLost(homeID)
			l.want("left", labWeb, "home")
		})
	}
}

// A tunnel that runs through the home tunnel keeps running through it at
// home; only what is routed to the home tunnel itself goes direct.
func TestPauseCarrier(t *testing.T) {
	setFor(t, &proofMaxRTT, 5*time.Second)
	setFor(t, &idleAfter, time.Millisecond)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	outerConf, outerSrv := testServer(t, "outer", port, nil, pc.LocalAddr().String())
	innerConf, _ := testServer(t, "inner", 51903, conn.Bind(&tunnelBind{carrier: outerSrv, v4: netip.MustParseAddr("10.9.0.1")}), "10.9.0.1:51903")
	for _, onDemand := range []bool{true, false} {
		l := newRouteLab(t, js(map[string]any{"on_demand": onDemand, "default": "tunnel:home", "apps": map[string]string{"in": "tunnel:inner"},
			"tunnels": []map[string]string{{"name": "home", "conf": outerConf}, {"name": "inner", "conf": innerConf, "via": "home"}},
			"pause":   []map[string]any{{"tunnel": "home", "check": "handshake", "endpoint": homeEP, "wifi": []map[string]any{{"ssid": "home-wifi"}}}}}))
		l.at(homeEP, pc.LocalAddr().String())
		http := func() string { return get(t, l.apps) }
		if got := http(); got != "tunnel=outer" {
			t.Fatalf("mobile: %s", got)
		}
		l.as("in")
		if got := http(); got != "tunnel=inner" {
			t.Fatalf("mobile, inner: %s", got)
		}
		l.e.SetNetworkInfo(homeWiFi)
		l.waitState("paused")
		l.e.sleepIdle(time.Now().Add(time.Hour))
		if got := http(); got != "tunnel=inner" {
			t.Errorf("home, inner: %s", got)
		}
		l.as("app").want("home, outer", labWeb, "direct")
		if up, idle := tunnelState(l.e, "home"); !up || idle {
			t.Errorf("the carrier: up=%v idle=%v", up, idle)
		}
		l.e.Stop() // the same keys in the next round
	}
}

func TestPauseConfig(t *testing.T) {
	s := newLabServer(t, "home", 1)
	check := func(pause string) error {
		return CheckConfig(`{"tunnels":[{"name":"home","conf":` + js(s.conf) + `},{"name":"tor","type":"tor","conf":"client = builtin"},{"name":"ov","type":"openvpn","conf":"x"}],"pause":[` + pause + `]}`)
	}
	wifi := `"wifi":[{"ssid":"a"}]`
	for p, ok := range map[string]bool{
		`{"tunnel":"home","check":"handshake","endpoint":"192.168.1.2:51820",` + wifi + `}`:               true,
		`{"tunnel":"home","check":"handshake","endpoint":"[fd00::2]:51820","dns":"fd00::3",` + wifi + `}`: true,
		`{"tunnel":"home","check":"name",` + wifi + `}`:                                                   true,
		`{"tunnel":"ov","check":"name","wifi":[{"ssid":"a","bssid":["b"]}]}`:                              true,
		`{"tunnel":"ov","check":"handshake","endpoint":"192.168.1.2:51820",` + wifi + `}`:                 false,
		`{"tunnel":"tor","check":"name",` + wifi + `}`:                                                    false,
		`{"tunnel":"nope","check":"name",` + wifi + `}`:                                                   false,
		`{"tunnel":"home",` + wifi + `}`:                                                                  false,
		`{"tunnel":"home","check":"ssid",` + wifi + `}`:                                                   false,
		`{"tunnel":"home","check":"name"}`:                                                                false,
		`{"tunnel":"home","check":"name","wifi":[{"ssid":""}]}`:                                           false,
		`{"tunnel":"home","check":"handshake",` + wifi + `}`:                                              false,
		`{"tunnel":"home","check":"handshake","endpoint":"home.example:51820",` + wifi + `}`:              false,
		`{"tunnel":"home","check":"handshake","endpoint":"203.0.113.5:51820",` + wifi + `}`:               false, // answers from everywhere
		`{"tunnel":"home","check":"handshake","endpoint":"127.0.0.1:51820",` + wifi + `}`:                 false,
		`{"tunnel":"home","check":"name","dns":"pi.hole",` + wifi + `}`:                                   false,
		`{"tunnel":"home","check":"name",` + wifi + `},{"tunnel":"home","check":"name",` + wifi + `}`:     false,
	} {
		if err := check(p); (err == nil) != ok {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The server answers at the address of the last valid packet. While apps
// upload through the tunnel that is the tunnel's own socket, so its packets
// are held back for the check (gateBind); without that nearly every one fails.
func TestProofBusyTunnel(t *testing.T) {
	l, home, _, _ := pauseLab(t, map[string]any{"pause": nil})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	l.want("tunnel", labWeb, "home")
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := l.apps.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(labWeb))
			if err != nil {
				return
			}
			defer c.Close()
			for ctx.Err() == nil {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				c.Write(make([]byte, 1200))
			}
		}()
	}
	p := &pauseRule{}
	p.wg, _ = parseWG(home.conf)
	bind := l.e.tunnel("home").dev.Bind().(*gateBind)
	for i := range 5 {
		c, err := net.Dial("udp", home.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proveServer(ctx, p.wg, c, bind.hold); err != nil {
			t.Errorf("check %d: %v", i, err)
		}
		c.Close()
	}
}
