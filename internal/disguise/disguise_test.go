package disguise

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
)

// fake records what is sent through it.
type fake struct {
	mark uint32
	sent [][]byte
	errs map[int]error // by length of the packet
}

func (f *fake) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 7, nil }
func (f *fake) Close() error                                    { return nil }
func (f *fake) SetMark(m uint32) error                          { f.mark = m; return nil }
func (f *fake) BatchSize() int                                  { return 77 }
func (f *fake) ParseEndpoint(s string) (conn.Endpoint, error)   { return nil, errors.New(s) }
func (f *fake) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, b := range bufs {
		if err := f.errs[len(b)]; err != nil {
			return err
		}
		f.sent = append(f.sent, bytes.Clone(b))
	}
	return nil
}

type fakePin struct {
	fake
	v4, v6 uint32
}

func (f *fakePin) BindSocketToInterface4(i uint32, _ bool) error { f.v4 = i; return nil }
func (f *fakePin) BindSocketToInterface6(i uint32, _ bool) error { f.v6 = i; return nil }

type fakePeek struct{ fake }

func (f *fakePeek) PeekLookAtSocketFd4() (int, error) { return 4, nil }
func (f *fakePeek) PeekLookAtSocketFd6() (int, error) { return 6, nil }

type fakeBoth struct {
	fakePin
	fakePeek
}

func (f *fakeBoth) Open(p uint16) ([]conn.ReceiveFunc, uint16, error) { return f.fakePin.Open(p) }
func (f *fakeBoth) Close() error                                      { return nil }
func (f *fakeBoth) SetMark(m uint32) error                            { return f.fakePin.SetMark(m) }
func (f *fakeBoth) BatchSize() int                                    { return 1 }
func (f *fakeBoth) ParseEndpoint(s string) (conn.Endpoint, error)     { return f.fakePin.ParseEndpoint(s) }
func (f *fakeBoth) Send(b [][]byte, e conn.Endpoint) error            { return f.fakePin.Send(b, e) }

func initiation() []byte {
	p := make([]byte, 148)
	p[0] = 1
	return p
}

// The optional interfaces of the platform's Bind stay reachable, and are not
// claimed when it has none; mark, batch size and endpoints are the inner's.
func TestWrapPassesThrough(t *testing.T) {
	f := &fake{}
	w := Wrap(f, defaults)
	if _, ok := w.(conn.BindSocketToInterface); ok {
		t.Error("claims BindSocketToInterface")
	}
	if _, ok := w.(conn.PeekLookAtSocketFd); ok {
		t.Error("claims PeekLookAtSocketFd")
	}
	if w.SetMark(0x5301); f.mark != 0x5301 || w.BatchSize() != 77 {
		t.Errorf("mark %#x, batch %d", f.mark, w.BatchSize())
	}
	if _, port, err := w.Open(0); port != 7 || err != nil {
		t.Error("Open", port, err)
	}
	pin := &fakePin{}
	b, ok := Wrap(pin, defaults).(conn.BindSocketToInterface)
	if !ok {
		t.Fatal("BindSocketToInterface lost")
	}
	b.BindSocketToInterface4(11, false)
	b.BindSocketToInterface6(12, false)
	if pin.v4 != 11 || pin.v6 != 12 {
		t.Errorf("pinned to %d %d", pin.v4, pin.v6)
	}
	k, ok := Wrap(&fakePeek{}, defaults).(conn.PeekLookAtSocketFd)
	if !ok {
		t.Fatal("PeekLookAtSocketFd lost")
	}
	if fd, _ := k.PeekLookAtSocketFd4(); fd != 4 {
		t.Errorf("fd %d", fd)
	}
	both := Wrap(&fakeBoth{}, defaults)
	_, ok1 := both.(conn.BindSocketToInterface)
	_, ok2 := both.(conn.PeekLookAtSocketFd)
	if !ok1 || !ok2 {
		t.Error("both interfaces:", ok1, ok2)
	}
	// the real one of this platform
	def := conn.NewDefaultBind()
	_, a := def.(conn.BindSocketToInterface)
	_, b2 := Wrap(def, defaults).(conn.BindSocketToInterface)
	if a != b2 || (runtime.GOOS == "windows" && !b2) {
		t.Errorf("default bind can be pinned: %v, wrapped %v", a, b2)
	}
}

func TestSendOnlyBeforeInitiation(t *testing.T) {
	f := &fake{}
	w := Wrap(f, defaults)
	response, keepalive, data := make([]byte, 92), make([]byte, 32), make([]byte, 148)
	response[0], keepalive[0], data[0] = 2, 4, 4 // data of the size of an initiation
	for _, p := range [][]byte{response, keepalive, data} {
		w.Send([][]byte{p}, nil)
	}
	if len(f.sent) != 3 {
		t.Fatalf("%d packets for 3", len(f.sent))
	}
	f.sent = nil
	ini := initiation()
	if err := w.Send([][]byte{ini}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 8 || !bytes.Equal(f.sent[7], ini) {
		t.Fatalf("%d packets, the last of %d bytes", len(f.sent), len(f.sent[len(f.sent)-1]))
	}
	if s := f.sent[0]; len(s) != 20 || binary.BigEndian.Uint32(s[4:]) != 0x2112a442 {
		t.Errorf("first packet %x", s)
	}
	for _, p := range f.sent[1:7] {
		if len(p) < 10 || len(p) > 50 {
			t.Errorf("filler of %d bytes", len(p))
		}
	}
	// filler that cannot be sent does not hold back the handshake
	f = &fake{errs: map[int]error{20: errors.New("no")}}
	if err := Wrap(f, defaults).Send([][]byte{ini}, nil); err != nil || len(f.sent) != 1 {
		t.Errorf("%v, %d sent", err, len(f.sent))
	}
	want := errors.New("handshake failed")
	if err := Wrap(&fake{errs: map[int]error{148: want}}, defaults).Send([][]byte{ini}, nil); err != want {
		t.Errorf("error of the handshake: %v", err)
	}
}

func TestLimits(t *testing.T) {
	decoy := func(n int) wgconf.Decoy {
		d, err := wgconf.ParseDecoy(fmt.Sprintf("<r %d>", n))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	p, notes := For(&wgconf.Config{}, 1280)
	if p.Count != 6 || p.Min != 10 || p.Max != 50 || len(p.First) != 1 || notes != nil {
		t.Errorf("defaults: %+v %v", p, notes)
	}
	// the file's own values replace all of the defaults
	p, notes = For(&wgconf.Config{Amnezia: &wgconf.Amnezia{Jc: 3, Jmin: 40, Jmax: 70}}, 1280)
	if p.Count != 3 || p.Min != 40 || p.Max != 70 || p.First != nil || notes != nil {
		t.Errorf("file: %+v %v", p, notes)
	}
	p, notes = For(&wgconf.Config{Amnezia: &wgconf.Amnezia{Jc: 120, Jmin: 1400, Jmax: 9000, I: []wgconf.Decoy{decoy(1312), decoy(1313)}}}, 1280)
	if p.Count != maxCount || p.Max != 1232 || p.Min != 1232 || len(p.First) != 1 || len(notes) != 3 {
		t.Errorf("large values: %+v %v", p, notes)
	}
	for _, q := range p.packets() {
		if len(q) > 1280+wgOverhead {
			t.Errorf("packet of %d bytes", len(q))
		}
	}
	// a tunnel in a tunnel has less room
	if p, _ = For(&wgconf.Config{Amnezia: &wgconf.Amnezia{Jc: 1, Jmax: 1200}}, 1120); p.Max != 1152 {
		t.Errorf("mtu 1120: %+v", p)
	}
}

// stickyEP is an endpoint that knows the local address it was reached at.
type stickyEP struct {
	conn.StdNetEndpoint
	cleared bool
}

func (e *stickyEP) ClearSrc() { e.cleared = true }

type fakeRecv struct {
	fake
	eps []*stickyEP
}

func (f *fakeRecv) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for i, e := range f.eps {
			sizes[i], eps[i] = 5, e
		}
		sizes[len(f.eps)] = 0 // an empty slot has no endpoint
		return len(f.eps) + 1, nil
	}}, 7, nil
}

// Behind the wrapper the local address of received packets is forgotten: it
// would pin the tunnel to the old network (see Open).
func TestSourceNotSticky(t *testing.T) {
	if !conn.StdNetSupportsStickySockets {
		t.Skip("no sticky sockets here")
	}
	f := &fakeRecv{eps: []*stickyEP{{}, {}}}
	fns, _, err := Wrap(f, defaults).Open(0)
	if err != nil {
		t.Fatal(err)
	}
	n, err := fns[0](make([][]byte, 3), make([]int, 3), make([]conn.Endpoint, 3))
	if n != 3 || err != nil || !f.eps[0].cleared || !f.eps[1].cleared {
		t.Errorf("%d %v %v", n, err, f.eps)
	}
}

// --- end to end against an unmodified wireguard-go

// relay stands for the network between client and server, with an optional
// filter that sees the client's packets (n = how many came before in the
// flow) and says which pass; a refused packet ends its flow when kill is set.
type relay struct {
	addr   string
	mu     sync.Mutex
	pkts   [][]byte // what the client sent, first bytes and length below
	passes func(n int, p []byte) bool
	gone   atomic.Bool // the address no longer exists: nothing passes, either way
}

func newRelay(t *testing.T, server string, passes func(n int, p []byte) bool) *relay {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{addr: c.LocalAddr().String(), passes: passes}
	type flow struct {
		up   net.Conn
		n    int
		dead bool
	}
	flows := map[string]*flow{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			for _, f := range flows {
				f.up.Close()
			}
		}()
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			p := bytes.Clone(buf[:n])
			f := flows[from.String()]
			if f == nil {
				up, err := net.Dial("udp4", server)
				if err != nil {
					return
				}
				f = &flow{up: up}
				flows[from.String()] = f
				go func() {
					buf := make([]byte, 65536)
					for {
						n, err := up.Read(buf)
						if errors.Is(err, net.ErrClosed) {
							return
						}
						if err == nil && !r.gone.Load() {
							c.WriteTo(buf[:n], from)
						}
					}
				}()
			}
			r.mu.Lock()
			r.pkts = append(r.pkts, p)
			r.mu.Unlock()
			if !f.dead && r.passes != nil && !r.passes(f.n, p) {
				f.dead = true
			}
			f.n++
			if !f.dead && !r.gone.Load() {
				f.up.Write(p)
			}
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return r
}

// take returns the packets since the last call.
func (r *relay) take() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pkts
	r.pkts = nil
	return p
}

// blocksStart: a filter that judges a flow by its first packet.
func blocksStart(n int, p []byte) bool { return n > 0 || !isInitiation(p) }

// blocksAll: a filter that looks at every packet.
func blocksAll(_ int, p []byte) bool { return !isInitiation(p) }

type client struct {
	dev  *device.Device
	net  *netstack.Net
	peer device.NoisePublicKey
}

const serverIP = "10.66.0.1"

// server starts a standard WireGuard server that echoes TCP on port 7.
func server(t *testing.T, cpub wgtypes.Key) (addr string, pub wgtypes.Key) {
	t.Helper()
	priv, _ := wgtypes.GeneratePrivateKey()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(serverIP)}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "server: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\npublic_key=%x\nallowed_ip=10.66.0.2/32\n", priv[:], port, cpub[:])); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	l, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort(serverIP + ":7"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return fmt.Sprintf("127.0.0.1:%d", port), priv.PublicKey()
}

func setup(t *testing.T, disguised bool, passes func(int, []byte) bool) (*client, *relay, string) {
	t.Helper()
	priv, _ := wgtypes.GeneratePrivateKey()
	srv, spub := server(t, priv.PublicKey())
	r := newRelay(t, srv, passes)
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.2")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	b := conn.NewDefaultBind()
	if disguised {
		p, _ := For(&wgconf.Config{}, 1420)
		b = Wrap(b, p)
	}
	dev := device.NewDevice(tdev, b, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\n", priv[:], spub[:], r.addr)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return &client{dev: dev, net: tnet, peer: device.NoisePublicKey(spub)}, r, srv
}

func (c *client) echo(size int, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	k, err := c.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(serverIP+":7"))
	if err != nil {
		return err
	}
	defer k.Close()
	k.SetDeadline(time.Now().Add(wait))
	want := bytes.Repeat([]byte("shunt"), size/5)
	go k.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(k, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("wrong data")
	}
	return nil
}

func (c *client) handshake() bool {
	s, _ := c.dev.IpcGet()
	return !strings.Contains(s, "last_handshake_time_sec=0\n")
}

func initiations(ps [][]byte) (n int) {
	for _, p := range ps {
		if isInitiation(p) {
			n++
		}
	}
	return n
}

// disguisedStart: filler, then the initiation as the eighth packet. Data of
// the session before (the end of the last connection) may lie in between.
func disguisedStart(t *testing.T, what string, all [][]byte) {
	t.Helper()
	var ps [][]byte
	for _, p := range all {
		if !bytes.HasPrefix(p, []byte{4, 0, 0, 0}) {
			ps = append(ps, p)
		}
	}
	at := -1
	for i, p := range ps {
		if isInitiation(p) {
			at = i
			break
		}
	}
	if at < 7 {
		t.Fatalf("%s: initiation is packet %d", what, at+1)
	}
	if f := ps[at-7]; len(f) != 20 {
		t.Errorf("%s: filler starts with %d bytes", what, len(f))
	}
}

const patience = 20 * time.Second

func TestEndToEnd(t *testing.T) {
	c, r, srv := setup(t, true, nil)
	if err := c.echo(1<<20, patience); err != nil {
		t.Fatal(err)
	}
	ps := r.take()
	disguisedStart(t, "start", ps)
	if n := initiations(ps); n != 1 {
		t.Errorf("%d initiations", n)
	}
	small := 0
	for _, p := range ps[8:] {
		if p[0] != 4 || !bytes.Equal(p[1:4], []byte{0, 0, 0}) {
			small++
		}
	}
	if small > 0 {
		t.Errorf("%d packets after the handshake are no WireGuard data", small)
	}

	// rekey: WireGuard starts over, the filler comes again
	c.dev.LookupPeer(c.peer).ExpireCurrentKeypairs()
	if err := c.echo(1<<16, patience); err != nil {
		t.Fatal("after rekey:", err)
	}
	disguisedStart(t, "rekey", r.take())

	// new socket (network change): the session goes on, a later rekey works
	if err := c.dev.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	if err := c.echo(1<<16, patience); err != nil {
		t.Fatal("after BindUpdate:", err)
	}
	if n := initiations(r.take()); n != 0 {
		t.Errorf("BindUpdate made %d handshakes", n)
	}
	// the server has another address now (DDNS), as Engine.reconnect does it.
	// The old one is gone first: WireGuard follows the address of the last
	// packet it got, a late one from there would take the tunnel back
	r.gone.Store(true)
	time.Sleep(200 * time.Millisecond)
	r2 := newRelay(t, srv, nil)
	if err := c.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", hex.EncodeToString(c.peer[:]), r2.addr)); err != nil {
		t.Fatal(err)
	}
	if err := c.dev.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	c.dev.LookupPeer(c.peer).ExpireCurrentKeypairs()
	if err := c.echo(1<<16, patience); err != nil {
		t.Fatal("at the new address:", err)
	}
	disguisedStart(t, "new address", r2.take())
}

// A filter that drops a flow whose first packet is a WireGuard initiation.
func TestFilterFirstPacket(t *testing.T) {
	c, _, _ := setup(t, true, blocksStart)
	if err := c.echo(1<<16, patience); err != nil {
		t.Errorf("disguised: %v", err)
	}
	c, r, _ := setup(t, false, blocksStart)
	if err := c.echo(1<<10, 3*time.Second); err == nil || c.handshake() {
		t.Error("plain WireGuard got through: the filter does nothing")
	}
	if ps := r.take(); len(ps) == 0 || !isInitiation(ps[0]) {
		t.Error("plain WireGuard did not start with an initiation")
	}
}

// A filter that looks at every packet: the disguise does not help, and what
// it sends stays bounded by WireGuard's own retries (one in 5 s).
func TestFilterEveryPacket(t *testing.T) {
	for _, on := range []bool{false, true} {
		c, r, _ := setup(t, on, blocksAll)
		if err := c.echo(1<<10, 7*time.Second); err == nil || c.handshake() {
			t.Errorf("disguised %v: got through", on)
		}
		ps := r.take()
		n := initiations(ps)
		if n < 1 || n > 2 {
			t.Errorf("disguised %v: %d initiations in 7 s", on, n)
		}
		want := n
		if on {
			want = 8 * n
		}
		if len(ps) != want {
			t.Errorf("disguised %v: %d packets for %d initiations", on, len(ps), n)
		}
	}
}
