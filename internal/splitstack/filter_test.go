package splitstack

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Bob-Nixkoenner/the_shunt/internal/blocklist"
	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
)

func TestSetFilterBlocksAndRecords(t *testing.T) {
	l, err := blocklist.Parse("ads", strings.NewReader("ads.example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	if got := e.blockedName("firefox.exe", "ads.example.com."); got != "" {
		t.Fatalf("no filter set, blocked by %q", got)
	}
	e.SetFilter(blocklist.NewFilter(map[string][]*blocklist.List{"normal": {l}}, nil), "normal")
	if got := e.blockedName("firefox.exe", "Ads.Example.com."); got != "ads" {
		t.Fatalf("blocked by %q, want ads", got)
	}
	if got := e.blockedName("firefox.exe", "fine.example.com."); got != "" {
		t.Fatalf("fine.example.com blocked by %q", got)
	}
	if len(e.recent) != 1 || e.recent[0].Name != "ads.example.com" || e.recent[0].List != "ads" || e.recent[0].Level != "normal" {
		t.Fatalf("recent: %+v", e.recent)
	}
	e.SetFilter(nil, "")
	if got := e.blockedName("firefox.exe", "ads.example.com."); got != "" {
		t.Fatalf("filter removed, blocked by %q", got)
	}
}

// A Wi-Fi profile with its own lists filters with those on that Wi-Fi only;
// an empty list switches the filter off there; other networks keep the
// config's lists (Android: DNS filter lists per Wi-Fi, ssid = hash id).
func TestNetworkBlocklists(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ads, trk := write("ads", "ads.example.com\n"), write("trk", "trk.example.com\n")
	cfg := `{"default":"direct","direct_dns":"192.0.2.53",
		"blocklists":[{"name":"ads","path":"` + ads + `"}],
		"networks":[
			{"name":"wifi-a","link":"wifi","ssid":["aaaaaaaaaaaa"],"blocklists":[{"name":"trk","path":"` + trk + `"}]},
			{"name":"wifi-b","link":"wifi","ssid":["bbbbbbbbbbbb"],"blocklists":[]},
			{"name":"wifi","link":"wifi"}]}`
	c, err := parseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	if err := e.setRules(c); err != nil {
		t.Fatal(err)
	}
	check := func(ssid, name, want string) {
		t.Helper()
		e.mu.Lock()
		e.link, e.ssid = "wifi", ssid
		e.applyNetwork()
		e.mu.Unlock()
		if got := e.blockedName("app", name); got != want {
			t.Errorf("wifi %q: %s blocked by %q, want %q", ssid, name, got, want)
		}
	}
	check("", "ads.example.com.", "ads") // no id (no permission): the config's lists
	check("cccccccccccc", "ads.example.com.", "ads")
	check("aaaaaaaaaaaa", "trk.example.com.", "trk")
	check("aaaaaaaaaaaa", "ads.example.com.", "")
	check("bbbbbbbbbbbb", "ads.example.com.", "") // empty: no filter on this Wi-Fi
	e.SetFilter(blocklist.NewFilter(map[string][]*blocklist.List{"x": nil}, nil), "x")
	check("bbbbbbbbbbbb", "ads.example.com.", "") // not the platform's filter either
	check("", "ads.example.com.", "ads")
}

// Names and lists the user allows are never blocked, with their subdomains;
// an empty or missing allowlist does not stop the filter.
func TestAllowNamesAndLists(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ads := write("ads", "||example.com^\ntracker.test\n")
	allow := write("allow", "# mine\n@@||good.example.com^\nshop.tracker.test\n")
	empty := write("empty", "# nothing\n")
	cfg := `{"default":"direct","direct_dns":"192.0.2.53",
		"blocklists":[{"name":"ads","path":"` + ads + `"}],
		"allow":["Ok.example.com", "not a name"],
		"allow_lists":[{"name":"allow","path":"` + allow + `"},{"name":"e","path":"` + empty + `"},{"name":"gone","path":"` + dir + `/missing"}]}`
	c, err := parseConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	if err := e.setRules(c); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"x.example.com.":           "ads",
		"ok.example.com.":          "", // allowed by name
		"deep.ok.example.com.":     "", // and its subdomains
		"good.example.com.":        "", // allowed by list (@@||)
		"a.good.example.com.":      "",
		"tracker.test.":            "ads", // not allowed
		"shop.tracker.test.":       "",    // exact entry in the list
		"other.shop.tracker.test.": "",    // plain list entries are exact: not blocked at all
	} {
		if got := e.blockedName("app", name); got != want {
			t.Errorf("%s blocked by %q, want %q", name, got, want)
		}
	}
}

// One broken list (an error page, a missing file) must not stop the VPN nor
// the other lists: it is skipped, logged and named in the status, for the
// config's lists and for those of a network.
func TestBrokenListIsSkipped(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ads, page := write("ads", "ads.example.com\n"), write("page", "<html>404 not found</html>\n")
	var mu sync.Mutex
	var log []string
	appDev, _, _ := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	link, stop := TunLink(appDev, 1280)
	defer appDev.Close()
	defer stop()
	e, err := New(Options{Link: link, Log: func(s string) { mu.Lock(); log = append(log, s); mu.Unlock() }}, `{"default":"block",
		"blocklists":[{"name":"page","path":"`+page+`"},{"name":"ads","path":"`+ads+`"},{"name":"gone","path":"`+dir+`/gone"}],
		"allow_lists":[{"name":"dir","path":"`+dir+`"}],
		"networks":[
			{"name":"wifi","link":"wifi","blocklists":[{"name":"ads","path":"`+ads+`"},{"name":"page","path":"`+page+`"}]},
			{"name":"mobile","link":"mobile","blocklists":[{"name":"page","path":"`+page+`"}]}]}`)
	if err != nil {
		t.Fatalf("a broken list stopped the engine: %v", err)
	}
	defer e.Stop()
	for _, l := range []string{"", "wifi"} {
		e.SetNetwork(l, "")
		if got := e.blockedName("app", "ads.example.com."); got != "ads" {
			t.Errorf("link %q: blocked by %q, want ads", l, got)
		}
	}
	e.SetNetwork("mobile", "") // only a broken list there
	if got := e.blockedName("app", "ads.example.com."); got != "" {
		t.Errorf("mobile: blocked by %q, want nothing", got)
	}
	var st struct {
		FilterErrors []struct {
			Name, Error string
			Old         bool
		} `json:"filter_errors"`
	}
	json.Unmarshal([]byte(e.Status()), &st)
	var names []string
	for _, f := range st.FilterErrors {
		names = append(names, f.Name)
		if f.Error == "" || f.Old {
			t.Errorf("filter error %+v", f)
		}
	}
	if got := strings.Join(names, " "); got != "page gone dir" {
		t.Errorf("filter_errors %q, want each broken list once", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if all := strings.Join(log, "\n"); strings.Count(all, "DNS filter: list page") != 1 || !strings.Contains(all, "DNS filter: list gone") {
		t.Errorf("log:\n%s", all)
	}
}

// A reload with a list that broke meanwhile keeps the names read before and
// still applies the rest of the change (here: an app is blocked now).
func TestReloadKeepsBrokenList(t *testing.T) {
	path := t.TempDir() + "/ads"
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e := &Engine{}
	reload := func(apps string) {
		t.Helper()
		if err := e.SetRules(`{"default":"direct","apps":{` + apps + `},"on_demand":true,"blocklists":[{"name":"ads","path":"` + path + `"}]}`); err != nil {
			t.Fatalf("reload: %v", err)
		}
	}
	check := func(what, name, want string) {
		t.Helper()
		if got := e.blockedName("app", name); got != want {
			t.Errorf("%s: %s blocked by %q, want %q", what, name, got, want)
		}
	}
	write("ads.example.com\n")
	reload("")
	check("good list", "ads.example.com.", "ads")
	write("<html>captive portal</html>\n")
	reload(`"game":"block"`)
	check("broken list", "ads.example.com.", "ads")
	if r, _ := e.routeFor(&flow{app: "game", proto: 6, dst: netip.MustParseAddrPort("192.0.2.1:443")}, false); r != RouteBlock {
		t.Errorf("the rule of the same reload is not in force: %s", r)
	}
	if len(e.listErrs) != 1 || !e.listErrs[0].Old {
		t.Errorf("list errors %+v", e.listErrs)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	reload("")
	check("missing list", "ads.example.com.", "ads")
	write("new.example.com\n")
	reload("")
	check("repaired list", "new.example.com.", "ads")
	check("repaired list", "ads.example.com.", "")
	if len(e.listErrs) != 0 {
		t.Errorf("list errors after the repair %+v", e.listErrs)
	}
	if err := e.SetRules(`{"default":"direct","on_demand":true}`); err != nil {
		t.Fatal(err)
	}
	check("switched off", "new.example.com.", "")
}
