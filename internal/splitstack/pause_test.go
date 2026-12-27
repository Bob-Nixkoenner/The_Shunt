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

// No name: the app is closed, Android does not tell it.
var homeWiFi = NetInfo{ID: homeID, Link: "wifi", Routes: []netip.Prefix{netip.MustParsePrefix("192.168.178.0/24")}, Key: "192.168.178.50 192.168.178.1"}

// pauseLab: "home" is not needed at home; "work" is another tunnel.
func pauseLab(t *testing.T, more map[string]any, maxRTT ...time.Duration) (l *routeLab, home, work labServer, cfg func(...map[string]any) string) {
	t.Helper()
	setFor(t, &proofMaxRTT, 5*time.Second) // busy test machines
	if len(maxRTT) > 0 {
		proofMaxRTT = maxRTT[0]
	}
	setFor(t, &proofWait, 300*time.Millisecond)
	setFor(t, &pauseRetries, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond})
	home, work = newLabServer(t, "home", 1), newLabServer(t, "work", 2)
	cfg = func(ms ...map[string]any) string {
		m := map[string]any{"tunnels": []map[string]string{{"name": "home", "conf": home.conf}, {"name": "work", "conf": work.conf}},
			"default": "tunnel:home", "direct_dns": "192.0.2.53",
			"pause": []map[string]any{{"tunnel": "home", "endpoint": homeEP, "dns": "192.168.178.3"}}}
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
	l.waitState("paused") // proven again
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

// A Wi-Fi with the same addresses where the tunnel's server does not answer:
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

	// other reasons to stay on the tunnel: the server would answer, but is not asked
	l.at(homeEP, home.addr)
	cafe := homeWiFi
	cafe.ID, cafe.Routes = 9, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	unknown, wired, unnamed := homeWiFi, homeWiFi, homeWiFi
	unknown.Routes, wired.Link, unnamed.ID = nil, "ethernet", 0
	for _, x := range []struct {
		state string
		n     NetInfo
	}{{pauseOtherNet, cafe}, {pauseOtherNet, unknown}, {pauseElsewhere, wired}, {pauseUnsupported, unnamed}} {
		asked := l.asked(homeEP)
		l.e.SetNetworkInfo(x.n)
		l.waitState(x.state)
		l.want(x.state, labWeb, "home")
		if n := l.asked(homeEP) - asked; n != 0 {
			t.Errorf("%s: asked %d times", x.state, n)
		}
	}
	if out := l.direct(); len(out) != 0 {
		t.Errorf("went out directly: %q", out)
	}

	l.at(homeEP, silent.LocalAddr().String())
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("no_answer")
	l.at(homeEP, home.addr)
	l.waitState("paused") // the Wi-Fi was only slow to come up
	l.want("home after all", labWeb, "direct")
}

// Where the server does not answer it is asked a few times and then left
// alone until the network changes; "Test now" asks once more.
func TestPauseAsksSparingly(t *testing.T) {
	l, home, _, _ := pauseLab(t, nil)
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer silent.Close()
	l.at(homeEP, silent.LocalAddr().String())
	other := homeWiFi
	other.ID = 20
	l.e.SetNetworkInfo(other)
	l.e.pauseWG.Wait() // the checks end by themselves
	if n := l.asked(homeEP); n != 1+len(pauseRetries) {
		t.Errorf("asked %d times", n)
	}
	named := other
	named.SSID = "cafe" // the app was opened: the same network
	l.e.SetNetworkInfo(named)
	l.e.pauseWG.Wait()
	if n := l.asked(homeEP); n != 1+len(pauseRetries) {
		t.Errorf("asked again without a change: %d times", n)
	}
	if st, _ := l.e.CheckHome("home", home.conf, homeEP); st != pauseNoAnswer {
		t.Errorf("test now: %s", st)
	}
	l.at(homeEP, home.addr)
	if st, _ := l.e.CheckHome("home", home.conf, homeEP); st != pausePaused {
		t.Errorf("test now, server there: %s", st)
	}
	l.waitState("paused") // the rule in force profits
	l.want("after the test", labWeb, "direct")
	if st, _ := l.e.CheckHome("home", home.conf, "203.0.113.5:51820"); st != pauseBadEndpoint {
		t.Errorf("public address: %s", st)
	}
	if st, _ := l.e.CheckHome("home", home.conf, "10.1.2.3:51820"); st != pauseOtherNet {
		t.Errorf("address of another network: %s", st)
	}
	l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	if st, _ := l.e.CheckHome("home", home.conf, homeEP); st != pauseElsewhere {
		t.Errorf("on mobile data: %s", st)
	}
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

// The same connection to the Wi-Fi with other addresses or another gateway is
// another network: no pause before a new proof. A name that becomes known
// changes nothing.
func TestPauseChangedNetwork(t *testing.T) {
	l, home, _, _ := pauseLab(t, nil)
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer silent.Close()
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("paused")
	c := l.want("home", labWeb, "direct")
	n := homeWiFi
	n.SSID = "home-wifi"
	l.e.SetNetworkInfo(n)
	l.stays("name known now", c)

	n.Key = "192.168.178.50 192.168.178.254"
	l.e.SetNetworkInfo(n)
	l.cutSoon("another gateway", c)
	l.waitState("paused") // proven again
	c = l.want("another gateway", labWeb, "direct")

	l.at(homeEP, silent.LocalAddr().String())
	n.Routes = append(slices.Clone(n.Routes), netip.MustParsePrefix("fd00::/64"))
	l.e.SetNetworkInfo(n)
	l.want("other networks", labWeb, "home") // at once, while it is being checked
	l.cutSoon("other networks", c)
	l.waitState("no_answer")
}

// Panic goes before everything: with a paused tunnel and a destination rule
// nothing gets out and nobody is asked for a proof. Afterwards the pause
// needs a new one.
func TestPausePanic(t *testing.T) {
	setFor(t, &pauseRecheck, 30*time.Millisecond) // it would ask all the time
	l, home, work, cfg := pauseLab(t, map[string]any{"apps": map[string]string{"dir": "direct", "red": "tunnel:home"},
		"app_dns": map[string]string{"red": "redirect"},
		"rules":   []map[string]any{{"cidr": []string{"192.168.178.0/24"}, "route": "tunnel:home", "keep_block": true}}})
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState("paused")
	def := l.want("home, default", labWeb, "direct")
	rule := l.as("dir").want("home, rule", labBox, "direct")

	l.e.SetPanic(true)
	l.cutSoon("panic, default", def)
	l.cutSoon("panic, rule", rule)
	if st := l.pauseState("home").State; st != pausePanic {
		t.Errorf("state in panic: %s", st)
	}
	l.e.pauseWG.Wait()
	l.direct()
	asked := l.asked(homeEP)
	blocked := func(when string) {
		t.Helper()
		l.as("app").want(when+", default", labWeb, "refused")
		l.want(when+", rule", labBox, "refused")
		l.as("dir").want(when+", direct app", labWeb, "refused")
		l.want(when+", direct app, rule", labBox, "refused")
		for _, app := range []string{"app", "red"} { // to the VPN's DNS; "red" is redirected
			if got := l.as(app).lookup(); strings.HasPrefix(got, "192.0.2.") {
				t.Errorf("%s: %s got the name %s", when, app, got)
			}
		}
	}
	blocked("panic")
	// whatever happens meanwhile
	l.rules(cfg(map[string]any{"pause": []map[string]any{{"tunnel": "home", "endpoint": homeEP}}}))
	blocked("panic, other rules")
	l.e.SetNetworkInfo(NetInfo{ID: 1, Link: "mobile"})
	l.e.SetNetworkInfo(homeWiFi)
	blocked("panic, home again")
	if st, _ := l.e.CheckHome("home", home.conf, homeEP); st != pausePanic {
		t.Errorf("test now in panic: %s", st)
	}
	time.Sleep(100 * time.Millisecond)
	if n := l.asked(homeEP) - asked; n != 0 {
		t.Errorf("asked for a proof %d times in panic", n)
	}
	if out := l.direct(); len(out) != 0 {
		t.Errorf("panic: went out %q", out)
	}

	// lifted where somebody else took over meanwhile: the old proof is worth nothing
	l.at(homeEP, work.addr)
	l.e.SetPanic(false)
	l.as("app").want("lifted, no proof", labWeb, "home")
	l.as("dir").want("lifted, no proof, rule", labBox, "home")
	l.waitState("no_answer")
	if out := l.direct(); len(out) != 0 {
		t.Errorf("lifted without a proof: went out %q", out)
	}
	l.e.SetPanic(true)
	l.at(homeEP, home.addr)
	l.e.SetPanic(false)
	l.waitState("paused")
	l.want("lifted, new proof, rule", labBox, "direct")
	if out := l.direct(); !slices.Equal(out, []string{"net7 tcp " + labBox}) {
		t.Errorf("lifted, new proof: went out %q", out)
	}
}

// Started in panic (the app keeps it over restarts): nobody is asked.
func TestPauseStartedInPanic(t *testing.T) {
	l, home, _, _ := pauseLab(t, map[string]any{"panic": true})
	l.at(homeEP, home.addr)
	l.e.SetNetworkInfo(homeWiFi)
	l.waitState(pausePanic)
	l.want("started in panic", labWeb, "refused")
	if n := l.asked(homeEP); n != 0 {
		t.Errorf("asked %d times", n)
	}
	l.e.SetPanic(false)
	l.waitState("paused")
}

// The phone roams to another access point with the app closed: no event, no
// name, the same addresses. When the server does not answer there, the next
// recheck ends the pause.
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
	on := map[string]any{"pause": []map[string]any{{"tunnel": "home", "endpoint": homeEP}}}
	l.rules(cfg(on))
	l.waitState("paused")
	l.cutSoon("pause added", c)
	c = l.want("pause added", labWeb, "direct")
	l.rules(cfg(on, map[string]any{"apps": map[string]string{"other": "block"}}))
	l.stays("another setting", c)
	l.rules(cfg())
	l.cutSoon("pause removed", c)
	l.want("pause removed", labWeb, "home")
	if err := l.e.SetRules(cfg(map[string]any{"pause": []map[string]any{{"tunnel": "nope", "endpoint": homeEP}}})); err == nil {
		t.Error("pause for an unknown tunnel accepted")
	}
}

// link:wifi goes out on a socket of that Wi-Fi, and blocks from the moment
// the phone has left it.
func TestLinkRouteBound(t *testing.T) {
	l, _, _, _ := pauseLab(t, map[string]any{"default": "link:wifi"})
	l.e.SetNetworkInfo(NetInfo{ID: 5, Link: "wifi"})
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
			"pause":   []map[string]any{{"tunnel": "home", "endpoint": homeEP}}}))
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
	for p, ok := range map[string]bool{
		`{"tunnel":"home","endpoint":"192.168.1.2:51820"}`:               true,
		`{"tunnel":"home","endpoint":"[fd00::2]:51820","dns":"fd00::3"}`: true,
		// from before: by the name of the Wi-Fi alone
		`{"tunnel":"home","check":"name","wifi":[{"ssid":"a"}]}`: false,
		`{"tunnel":"home"}`: false,
		`{"tunnel":"ov","endpoint":"192.168.1.2:51820"}`:                                                    false,
		`{"tunnel":"tor","endpoint":"192.168.1.2:51820"}`:                                                   false,
		`{"tunnel":"nope","endpoint":"192.168.1.2:51820"}`:                                                  false,
		`{"tunnel":"home","endpoint":"home.example:51820"}`:                                                 false,
		`{"tunnel":"home","endpoint":"192.168.1.2"}`:                                                        false,
		`{"tunnel":"home","endpoint":"192.168.1.2:0"}`:                                                      false,
		`{"tunnel":"home","endpoint":"203.0.113.5:51820"}`:                                                  false, // answers from everywhere
		`{"tunnel":"home","endpoint":"100.64.0.1:51820"}`:                                                   false,
		`{"tunnel":"home","endpoint":"127.0.0.1:51820"}`:                                                    false,
		`{"tunnel":"home","endpoint":"192.168.1.2:51820","dns":"pi.hole"}`:                                  false,
		`{"tunnel":"home","endpoint":"192.168.1.2:51820"},{"tunnel":"home","endpoint":"192.168.1.3:51820"}`: false,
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
	for _, disguise := range []bool{false, true} { // filler packets are another layer around the socket
		t.Run(fmt.Sprint("disguise ", disguise), func(t *testing.T) { proofBusyTunnel(t, disguise) })
	}
}

func proofBusyTunnel(t *testing.T, disguise bool) {
	home := newLabServer(t, "home", 1)
	setFor(t, &proofMaxRTT, 5*time.Second)
	setFor(t, &proofWait, 300*time.Millisecond)
	l := newRouteLab(t, js(map[string]any{"default": "tunnel:home", "tunnels": []map[string]any{{"name": "home", "conf": home.conf, "disguise": disguise}}}))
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
	gate := l.e.tunnel("home").gate
	if gate == nil {
		t.Fatal("the tunnel's packets cannot be held")
	}
	for i := range 5 {
		c, err := net.Dial("udp", home.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proveServer(ctx, p.wg, c, gate.hold); err != nil {
			t.Errorf("check %d: %v", i, err)
		}
		c.Close()
	}
}
