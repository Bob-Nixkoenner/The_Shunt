package config

import (
	"strings"
	"testing"
)

const valid = `
[daemon]
default_route = "tunnel:vps"

[tunnel.vps]
config = "vps.conf"

[group.torrent]

[[rule]]
name = "ssh direct"
port = ["tcp/22"]
route = "direct"

[[rule]]
group = ["torrent"]
cidr = ["192.168.0.0/16", "fd00::/8", "10.0.0.1"]
port = ["udp/6881-6889"]
route = "block"
`

func TestParseValid(t *testing.T) {
	c, err := Parse(valid)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tunnels["vps"].Interface != "sh-vps" || c.Tunnels["vps"].Driver != "auto" {
		t.Errorf("defaults not applied: %+v", c.Tunnels["vps"])
	}
	if got := len(c.Routes()); got != 3+len(LinkKinds) {
		t.Errorf("routes: %d", got)
	}
}

func TestParseInvalid(t *testing.T) {
	for name, in := range map[string]string{
		"unknown key":     "[daemon]\nfoo = 1\n",
		"unknown tunnel":  "[[rule]]\nport=[\"tcp/1\"]\nroute=\"tunnel:nope\"\n",
		"unknown group":   "[[rule]]\ngroup=[\"nope\"]\nroute=\"direct\"\n",
		"no selector":     "[[rule]]\nroute=\"direct\"\n",
		"bad port":        "[[rule]]\nport=[\"tcp/0\"]\nroute=\"direct\"\n",
		"bad range":       "[[rule]]\nport=[\"udp/9-1\"]\nroute=\"direct\"\n",
		"bad cidr":        "[[rule]]\ncidr=[\"300.1.1.1\"]\nroute=\"direct\"\n",
		"bad name":        "[tunnel.\"Bad_Name\"]\nconfig=\"x\"\n",
		"long name":       "[tunnel.abcdefghijk]\nconfig=\"x\"\n",
		"bad driver":      "[tunnel.a]\nconfig=\"x\"\ndriver=\"tap\"\n",
		"bad default":     "[daemon]\ndefault_route=\"somewhere\"\n",
		"bad lockdown":    "[daemon]\nboot_lockdown=\"yes\"\n",
		"bad timestamps":  "[daemon]\ntcp_timestamps=\"no\"\n",
		"bad check mode":  "[daemon]\nconfig_check=\"paranoid\"\n",
		"auth on wg":      "[tunnel.a]\nconfig=\"x\"\nauth=\"p\"\n",
		"via direct":      "[tunnel.a]\nconfig=\"x\"\nvia=\"direct\"\n",
		"via self":        "[tunnel.a]\nconfig=\"x\"\nvia=\"tunnel:a\"\n",
		"net no crit":     "[[network]]\nname=\"x\"\ndefault_route=\"direct\"\n",
		"net bad mac":     "[[network]]\nname=\"x\"\ngateway_mac=[\"zz\"]\ndefault_route=\"direct\"\n",
		"net bad route":   "[[network]]\nname=\"x\"\nssid=[\"a\"]\ndefault_route=\"tunnel:nope\"\n",
		"net dup":         "[[network]]\nname=\"x\"\nssid=[\"a\"]\ndefault_route=\"direct\"\n[[network]]\nname=\"x\"\nssid=[\"b\"]\ndefault_route=\"direct\"\n",
		"bad fw mode":     "[firewall]\nmode=\"maybe\"\n",
		"bad net fw":      "[[network]]\nname=\"x\"\nssid=[\"a\"]\ndefault_route=\"direct\"\nfirewall=\"x\"\n",
		"disguise kernel": "[tunnel.a]\nconfig=\"x\"\ndriver=\"kernel\"\ndisguise=true\n",
		"disguise ovpn":   "[tunnel.a]\nconfig=\"x\"\ndriver=\"openvpn\"\ndisguise=true\n",
		"via loop":        "[tunnel.a]\nconfig=\"x\"\nvia=\"tunnel:b\"\n[tunnel.b]\nconfig=\"y\"\nvia=\"tunnel:a\"\n",
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDisguise(t *testing.T) {
	c, err := Parse("[tunnel.a]\nconfig=\"x\"\ndisguise=true\n[tunnel.b]\nconfig=\"y\"\n")
	if err != nil || !c.Tunnels["a"].Disguise || c.Tunnels["b"].Disguise {
		t.Fatalf("%v %+v", err, c)
	}
	b, err := c.Encode()
	if err != nil || strings.Count(string(b), "disguise") != 1 {
		t.Fatalf("%v\n%s", err, b)
	}
}

func TestHopsAndOpenVPN(t *testing.T) {
	c, err := Parse("[tunnel.a]\nconfig=\"a.ovpn\"\ndriver=\"openvpn\"\nauth=\"a.auth\"\n[tunnel.b]\nconfig=\"b.conf\"\nvia=\"tunnel:a\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Tunnels["a"].IsOpenVPN() || c.Tunnels["b"].Via != "tunnel:a" {
		t.Errorf("%+v", c.Tunnels)
	}
}

func TestMatchNetwork(t *testing.T) {
	c, err := Parse(`
[[network]]
name = "home"
ssid = ["FritzBox"]
gateway_mac = ["AA:BB:CC:DD:EE:FF"]
default_route = "direct"

[[network]]
name = "office"
ssid = ["Corp", "Corp-5G"]
default_route = "block"
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ ssid, mac, want string }{
		{"FritzBox", "aa:bb:cc:dd:ee:ff", "home"},
		{"FritzBox", "11:22:33:44:55:66", ""}, // faked SSID
		{"FritzBox", "", ""},                  // gateway unknown: not trusted
		{"", "aa:bb:cc:dd:ee:ff", ""},         // wired, same router: SSID required
		{"Corp-5G", "", "office"},
		{"corp", "", ""},
	} {
		got := ""
		if n := c.MatchNetwork(tc.ssid, tc.mac); n != nil {
			got = n.Name
		}
		if got != tc.want {
			t.Errorf("%q %q: %q, want %q", tc.ssid, tc.mac, got, tc.want)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	c, err := Parse(valid)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Parse(string(b))
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if len(c2.Rules) != len(c.Rules) || c2.Rules[1].CIDR[2] != "10.0.0.1" || c2.Daemon.DefaultRoute != "tunnel:vps" {
		t.Fatalf("round trip lost data:\n%s", b)
	}
	for _, unwanted := range []string{"interface", "driver", "socket ="} {
		if strings.Contains(string(b), unwanted) {
			t.Errorf("default %q written:\n%s", unwanted, b)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(valid)
	f.Add("[[rule]]\napp=[\"firefox\"]\nargs=[\"-P sm\"]\nroute=\"block\"\n")
	f.Add("[dns.upstream.x]\naddr=\"https://1.1.1.1/dns-query\"\ntls_name=\"one\"\n")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := Parse(s)
		if err != nil {
			return
		}
		// whatever is accepted must survive an encode/parse round trip
		b, err := c.Encode()
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if _, err := Parse(string(b)); err != nil {
			t.Fatalf("round trip of accepted config failed: %v\n%s", err, b)
		}
	})
}

func TestFirewallMode(t *testing.T) {
	c, err := Parse("[firewall]\nmode = \"ask\"\n[[network]]\nname = \"home\"\nssid = [\"h\"]\ndefault_route = \"direct\"\nfirewall = \"off\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.FirewallMode("") != "ask" || c.FirewallMode("home") != "off" || c.FirewallTimeout() != 30 {
		t.Errorf("%s %s %d", c.FirewallMode(""), c.FirewallMode("home"), c.FirewallTimeout())
	}
	c, _ = Parse("")
	if c.FirewallMode("") != "off" {
		t.Error("default not off")
	}
}

func TestBootLockdown(t *testing.T) {
	const tun = "[tunnel.vps]\nconfig=\"x\"\n"
	for in, want := range map[string]bool{
		"": false,
		"[daemon]\ndefault_route=\"link:wifi\"\n":                                        false,
		"[daemon]\ndefault_route=\"block\"\n":                                            true,
		tun + "[daemon]\ndefault_route=\"tunnel:vps\"\n":                                 true,
		tun + "[daemon]\ndefault_route=\"tunnel:vps\"\nboot_lockdown=\"off\"\n":          false,
		"[daemon]\nboot_lockdown=\"on\"\n":                                               true,
		tun + "[[network]]\nname=\"cafe\"\nssid=[\"c\"]\ndefault_route=\"tunnel:vps\"\n": true,
	} {
		c, err := Parse(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := c.BootLockdownOn(); got != want {
			t.Errorf("%q: got %v", in, got)
		}
	}
}

func TestLinkRoutes(t *testing.T) {
	c := &Config{}
	r, err := c.ParseRoute("link:wifi")
	if err != nil || r.Kind != RouteLink || r.String() != "link:wifi" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := c.ParseRoute("link:carrier-pigeon"); err == nil {
		t.Error("unknown connection kind accepted")
	}
}

func TestDNSFilterConfig(t *testing.T) {
	base := "[tunnel.vps]\nconfig = \"vps.conf\"\n"
	for _, bad := range []string{
		"[dns_filter]\ndefault = \"strict\"\n",
		"[dns_filter]\nnormal = [\"../etc/passwd\"]\n",
		"[dns_filter]\nnormal = [\"http://example.com/list\"]\n",
		"[dns_filter]\nsource = \"http://example.com/\"\n",
		"[dns_filter]\nallow = [\"a b\"]\n",
		"[tunnel.x]\nconfig = \"x.conf\"\ndns_filter = \"max\"\n",
		"[[rule]]\ncidr = [\"10.0.0.0/8\"]\nroute = \"direct\"\ndns_filter = \"low\"\n",
		"[[rule]]\napp = [\"firefox\"]\n",
		"[[rule]]\ngroup = [\"g\"]\nport = [\"tcp/443\"]\ndns_filter = \"low\"\n[group.g]\n",
	} {
		if _, err := Parse(base + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	c, err := Parse(base + `
[[network]]
name = "work"
ssid = ["corp"]
default_route = "direct"
dns_filter = "paranoid"
[[rule]]
app = ["firefox"]
dns_filter = "low"
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.UsedFilterLevels(); strings.Join(got, ",") != "low,normal,paranoid" {
		t.Errorf("used levels %v", got)
	}
	f := c.Filter()
	if f.Default != FilterNormal || !strings.HasPrefix(strings.Join(f.Lists(FilterNormal), ","), "hagezi:light,hagezi:tif.mini,malware,Phishing-Angriffe,") {
		t.Errorf("defaults %+v", f)
	}
	if u := f.ListURL("easylist"); u != DefaultFilterSource+"easylist" {
		t.Errorf("url %s", u)
	}
	if u := f.ListURL("hagezi:tif.mini"); u != "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt" {
		t.Errorf("hagezi url %s", u)
	}
}

func TestSocksAddrLoopbackOnly(t *testing.T) {
	for a, ok := range map[string]bool{"": true, "127.0.0.1:1080": true, "[::1]:1080": true,
		"0.0.0.0:1080": false, "192.168.1.5:1080": false, "127.0.0.1": false, "127.0.0.1:0": false} {
		if err := validSocksAddr(a); (err == nil) != ok {
			t.Errorf("%q: err=%v", a, err)
		}
	}
}

func TestTorTunnel(t *testing.T) {
	ok, err := Parse("[tunnel.tor]\ndriver = \"tor\"\nbridges = [\"snowflake\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if tt := ok.Tunnels["tor"]; tt.Isolate != "app" || tt.Interface != "" {
		t.Errorf("defaults: %+v", tt)
	}
	for name, toml := range map[string]string{
		"dns":       "[tunnel.tor]\ndriver = \"tor\"\ndns = \"x\"\n",
		"config":    "[tunnel.tor]\ndriver = \"tor\"\nconfig = \"a.conf\"\n",
		"bridge":    "[tunnel.tor]\ndriver = \"tor\"\nbridges = [\"nonsense\"]\n",
		"isolate":   "[tunnel.tor]\ndriver = \"tor\"\nisolate = \"x\"\n",
		"not tor":   "[tunnel.v]\nconfig = \"a.conf\"\nbridges = [\"snowflake\"]\n",
		"allow_lan": "[tunnel.tor]\ndriver = \"tor\"\nallow_lan = true\n",
	} {
		if _, err := Parse(toml); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStealthDefaults(t *testing.T) {
	for _, src := range []string{"", "[daemon]\ndefault_route = \"direct\"\n"} {
		c, err := Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		if c.Daemon.DHCPHostname != HostnameNone || c.Daemon.MAC != MACRandom {
			t.Errorf("missing keys: hostname %q mac %q, want none/random", c.Daemon.DHCPHostname, c.Daemon.MAC)
		}
	}
	// set values stay, an explicit "" means: leave the profiles alone
	c, err := Parse("[daemon]\ndhcp_hostname = \"\"\nmac = \"stable\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Daemon.DHCPHostname != "" || c.Daemon.MAC != MACStable {
		t.Errorf("explicit values changed: %q %q", c.Daemon.DHCPHostname, c.Daemon.MAC)
	}
	// ... also after saving and reading again
	raw, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c2.Daemon.DHCPHostname != "" || c2.Daemon.MAC != MACStable {
		t.Errorf("after Encode: %q %q", c2.Daemon.DHCPHostname, c2.Daemon.MAC)
	}
	// a trusted network can still override
	c3, err := Parse("[[network]]\nname = \"home\"\nssid = [\"Home\"]\ndefault_route = \"direct\"\ndhcp_hostname = \"send\"\nmac = \"permanent\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if n := c3.MatchNetwork("Home", ""); n == nil || n.MAC != MACPermanent || n.DHCPHostname != HostnameSend {
		t.Errorf("profile override lost: %+v", n)
	}
}

func TestQuietFor(t *testing.T) {
	c, err := Parse(`
[[network]]
name = "plain"
ssid = ["a"]
default_route = "direct"
[[network]]
name = "lan"
ssid = ["b"]
default_route = "direct"
inbound = "lan"
[[network]]
name = "real-mac"
ssid = ["c"]
default_route = "direct"
mac = "permanent"
[[network]]
name = "named"
ssid = ["d"]
default_route = "direct"
dhcp_hostname = "send"
[[network]]
name = "forced"
ssid = ["e"]
default_route = "direct"
mac = "permanent"
quiet = true
`)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]bool{"": true, "plain": true, "unknown": true, "lan": false, "real-mac": false, "named": false, "forced": true} {
		if got := c.QuietFor(n); got != want {
			t.Errorf("QuietFor(%q) = %v, want %v", n, got, want)
		}
	}
	off, _ := Parse("[daemon]\nquiet = false\n[[network]]\nname = \"x\"\nssid = [\"x\"]\ndefault_route = \"direct\"\nquiet = true\n")
	if off.QuietFor("") || !off.QuietFor("x") {
		t.Error("daemon.quiet = false / network quiet = true")
	}
}

// The portal check is on by default, off with the strict config check (the
// opsec level), and an explicit captive_check always wins.
func TestCaptiveCheckOn(t *testing.T) {
	for _, tc := range []struct {
		toml string
		want bool
	}{
		{"", true},
		{"config_check = \"normal\"\n", true},
		{"config_check = \"strict\"\n", false},
		{"config_check = \"strict\"\ncaptive_check = true\n", true},
		{"captive_check = false\n", false},
		{"captive_check = true\n", true},
	} {
		c, err := Parse("[daemon]\n" + tc.toml)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Daemon.CaptiveCheckOn(); got != tc.want {
			t.Errorf("%q: CaptiveCheckOn = %v, want %v", tc.toml, got, tc.want)
		}
	}
}

// A network that only sets privacy options (no default_route) is valid and
// keeps [daemon] default_route; seen in the lab: shuntd did not start.
func TestNetworkWithoutDefaultRoute(t *testing.T) {
	c, err := Parse(`
[daemon]
default_route = "block"

[[network]]
name = "home"
gateway_mac = ["AA:BB:CC:DD:EE:FF"]
ssid = ["Home"]
mac = "permanent"
`)
	if err != nil {
		t.Fatalf("network without default_route: %v", err)
	}
	if n := c.MatchNetwork("Home", "aa:bb:cc:dd:ee:ff"); n == nil || n.DefaultRoute != "" {
		t.Fatalf("match: %+v", n)
	}
	if _, err := Parse(`
[[network]]
name = "x"
ssid = ["X"]
default_route = "nonsense"
`); err == nil {
		t.Fatal("a wrong default_route must still be refused")
	}
}
