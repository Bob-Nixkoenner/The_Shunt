package splitstack

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
)

// panicEngine starts an engine whose direct route ends at an echo server in
// the test; dials counts connections that left the engine, slow holds them
// up while dialing.
func panicEngine(t *testing.T, conf map[string]any, slow time.Duration) (e *Engine, open func() (net.Conn, error), dials *atomic.Int32) {
	t.Helper()
	dials = &atomic.Int32{}
	appDev, apps, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.111.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	link, stop := TunLink(appDev, 1280)
	open = func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return apps.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("192.0.2.1:80"))
	}
	js, _ := json.Marshal(conf)
	e, err = New(Options{Link: link, DialDirect: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		time.Sleep(slow)
		a, b := net.Pipe()
		go io.Copy(b, b)
		return a, nil
	}}, string(js))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Stop(); stop(); appDev.Close() })
	return e, open, dials
}

func panicOn(e *Engine) bool {
	var st struct {
		Override struct{ Panic bool }
	}
	json.Unmarshal([]byte(e.Status()), &st)
	return st.Override.Panic
}

// "panic": true in the config blocks from the start; new rules do not lift
// it, only SetPanic(false) does.
func TestStartInPanic(t *testing.T) {
	e, open, dials := panicEngine(t, map[string]any{"default": "direct", "panic": true}, 0)
	if !panicOn(e) {
		t.Error("status does not show panic")
	}
	if c, err := open(); err == nil {
		c.Close()
		t.Error("connection right after a start in panic")
	}
	if err := e.SetRules(`{"default":"direct"}`); err != nil {
		t.Fatal(err)
	}
	e.Pass(5 * time.Minute)
	if c, err := open(); err == nil {
		c.Close()
		t.Error("new rules or a pass lifted panic")
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("%d connections left the engine during panic", n)
	}
	e.Pass(0)
	e.SetPanic(false)
	c, err := open()
	if err != nil {
		t.Fatalf("after panic: %v", err)
	}
	c.Close()
	if err := e.SetRules(`{"default":"direct","panic":true}`); err != nil {
		t.Fatal(err)
	}
	if panicOn(e) {
		t.Error("SetRules switched panic on")
	}
}

// A connection that is still being made when panic comes is cut too.
func TestPanicCutsDialingFlow(t *testing.T) {
	e, open, dials := panicEngine(t, map[string]any{"default": "direct"}, 300*time.Millisecond)
	go func() {
		for dials.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		e.SetPanic(true)
	}()
	c, err := open()
	if err != nil {
		return // refused: fine as well
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("hi"))
	if _, err := io.ReadFull(c, make([]byte, 2)); err == nil {
		t.Error("a connection dialed before panic still works in panic")
	}
}

// Panic also ends and refuses connections that come in through a tunnel.
func TestPanicBlocksInbound(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:15716")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	e, peer, stop := inboundEngine(t, nil)
	defer stop()
	echo := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("hi")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 2))
		return err
	}
	dst := netip.MustParseAddrPort("10.9.0.1:15716")
	c, err := peer.DialContextTCPAddrPort(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echo(c); err != nil {
		t.Fatal(err)
	}
	e.SetPanic(true)
	if echo(c) == nil {
		t.Error("a running inbound connection survived panic")
	}
	if c, err := peer.DialContextTCPAddrPort(t.Context(), dst); err == nil {
		if echo(c) == nil {
			t.Error("new inbound connection during panic")
		}
		c.Close()
	}
	e.SetPanic(false)
	c2, err := peer.DialContextTCPAddrPort(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err := echo(c2); err != nil {
		t.Errorf("after panic: %v", err)
	}
}
