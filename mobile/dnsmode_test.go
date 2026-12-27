//go:build linux

package mobile

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Hard-coded DNS servers, per UID through the real TUN path: redirected
// queries get the tunnel's DNS and the filter, answered from the address the
// app asked; the same app ID in the work profile is another UID.
func TestDNSModePerUID(t *testing.T) {
	list := t.TempDir() + "/ads.txt"
	os.WriteFile(list, []byte("||ads.example.com^\n"), 0o644)
	tunnels := twoTunnels(t)
	cfg := func(def string, apps map[string]string) string {
		b, _ := json.Marshal(map[string]any{"tunnels": tunnels, "default": "tunnel:work", "dns_mode": def, "app_dns": apps,
			"blocklists": []map[string]string{{"name": "ads", "path": list}}})
		return string(b)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePlatform{}
	e, err := Start(fds[0], cfg("", map[string]string{"10001": "redirect", "1010001": "block"}), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	app := appStack(t, fds[1])
	google, own := netip.MustParseAddrPort("8.8.8.8:53"), netip.MustParseAddrPort(DNSAddr+":53")
	query := func(name string) []byte {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		b, _ := q.Pack()
		return b
	}
	text := func(b []byte) string {
		var r dns.Msg
		if r.Unpack(b) != nil || !r.Response {
			return "garbage"
		}
		if len(r.Answer) == 1 {
			return r.Answer[0].(*dns.A).A.String()
		}
		return dns.RcodeToString[r.Rcode]
	}
	udp := func(dst netip.AddrPort, name string) string {
		c, err := gonet.DialUDP(app, nil, nil, ipv4.ProtocolNumber) // not connected: takes packets from anybody
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.WriteTo(query(name), net.UDPAddrFromAddrPort(dst))
		buf := make([]byte, 1500)
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return "no answer"
		}
		if from.String() != dst.String() {
			t.Errorf("asked %s, the answer came from %s", dst, from)
		}
		return text(buf[:n])
	}
	tcp := func(dst netip.AddrPort, name string) string {
		c, err := gonet.DialTCP(app, full(dst), ipv4.ProtocolNumber)
		if err != nil {
			return "refused"
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		q := query(name)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		l := make([]byte, 2)
		if _, err := io.ReadFull(c, l); err != nil {
			return err.Error()
		}
		b := make([]byte, binary.BigEndian.Uint16(l))
		io.ReadFull(c, b)
		return text(b)
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("uid %d %s: %q, want %q", p.uid.Load(), what, got, want)
		}
	}
	p.uid.Store(10001)
	check("8.8.8.8", udp(google, "example.org."), serverIP.String())
	check("8.8.8.8 filter", udp(google, "ads.example.com."), "NXDOMAIN")
	check("8.8.8.8 filter over TCP", tcp(google, "ads.example.com."), "NXDOMAIN")
	check("DoT", tcp(netip.MustParseAddrPort("8.8.8.8:853"), "example.org."), "refused")
	p.uid.Store(1010001)
	check("8.8.8.8", udp(google, "example.org."), "REFUSED")
	check("own DNS", udp(own, "example.org."), "REFUSED")
	check("own DNS over TCP", tcp(own, "example.org."), "refused")
	p.uid.Store(10002) // default: asks 8.8.8.8 through the tunnel, where nobody answers
	check("8.8.8.8", udp(google, "ads.example.com."), "no answer")
	check("own DNS", udp(own, "example.org."), serverIP.String())

	// redirect for all with an exception, while the VPN runs
	if err := e.SetRules(cfg("redirect", map[string]string{"10001": "allow"})); err != nil {
		t.Fatal(err)
	}
	check("8.8.8.8 with redirect for all", udp(google, "ads.example.com."), "NXDOMAIN")
	p.uid.Store(10001)
	check("8.8.8.8 as the exception", udp(google, "example.org."), "no answer")
	if err := e.SetRules(cfg("nope", nil)); err == nil {
		t.Error("unknown dns_mode accepted")
	}
}
