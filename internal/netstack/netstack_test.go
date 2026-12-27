package netstack

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
)

func create(t *testing.T, addr string, dns ...netip.Addr) (tun.Device, *Net) {
	t.Helper()
	d, n, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr(addr)}, dns, 1420)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, n
}

// pump carries packets from a to b until a is closed.
func pump(a, b tun.Device) error {
	buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
	for {
		if _, err := a.Read(buf, sizes, 0); err != nil {
			return err
		}
		b.Write([][]byte{buf[0][:sizes[0]]}, 0)
	}
}

func TestDialByName(t *testing.T) {
	srv := netip.MustParseAddr("10.9.0.1")
	sd, sn := create(t, "10.9.0.1")
	cd, cn := create(t, "10.9.0.2", netip.MustParseAddr("10.9.0.2"), srv) // nobody listens at the first DNS server
	go pump(sd, cd)
	go pump(cd, sd)

	u, err := sn.ListenUDPAddrPort(netip.AddrPortFrom(srv, 53))
	if err != nil {
		t.Fatal(err)
	}
	go dns.ActivateAndServe(nil, u, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if q.Question[0].Name == "echo.test." && q.Question[0].Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "echo.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: srv.AsSlice()}}
		}
		w.WriteMsg(r)
	}))
	l, err := sn.ListenTCPAddrPort(netip.AddrPortFrom(srv, 7))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := l.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c, err := cn.DialContext(ctx, "tcp", "echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	want := make([]byte, 100_000)
	for i := range want {
		want[i] = byte(i * 7)
	}
	go c.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(want) {
		t.Fatalf("echo: %v", err)
	}
	if u, err := cn.DialContext(ctx, "udp", "10.9.0.1:9"); err != nil {
		t.Error(err)
	} else {
		u.Close()
	}
	for _, bad := range []string{"10.9.0.1", "10.9.0.1:x", "[::1]:7"} {
		if c, err := cn.DialContext(ctx, "tcp", bad); err == nil {
			c.Close()
			t.Errorf("%s: dialed", bad)
		}
	}
	if _, err := cn.DialContext(ctx, "unix", "x:1"); !errors.As(err, new(net.UnknownNetworkError)) {
		t.Errorf("unix: %v", err)
	}
}

// Close while connections write: no panic, nobody hangs, with a reader and
// without one (the writers then wait inside WriteNotify, a TCP one with its
// endpoint locked).
func TestCloseWhileWriting(t *testing.T) {
	for i := range 200 {
		d, n := create(t, "10.9.0.2")
		var all sync.WaitGroup
		if i%2 == 0 {
			all.Go(func() {
				buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
				for {
					if _, err := d.Read(buf, sizes, 0); err != nil {
						if !errors.Is(err, os.ErrClosed) {
							t.Errorf("read: %v", err)
						}
						return
					}
				}
			})
		}
		for p := range 4 {
			all.Go(func() {
				c, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(netip.MustParseAddr("10.9.0.1"), uint16(1000+p)))
				if err != nil {
					return // closed before
				}
				defer c.Close()
				for err == nil {
					_, err = c.Write(make([]byte, 500))
				}
			})
			all.Go(func() {
				if c, err := n.DialContextTCPAddrPort(t.Context(), netip.MustParseAddrPort("10.9.0.1:80")); err == nil {
					c.Close()
				}
			})
		}
		time.Sleep(time.Duration(i%5) * time.Millisecond)
		done := make(chan struct{})
		go func() { d.Close(); d.Close(); all.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Close or a writer hangs", i)
		}
		if _, err := d.Read([][]byte{make([]byte, 2048)}, []int{0}, 0); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("read after Close: %v", err)
		}
	}
}
