// Package disguise hides the start of a WireGuard connection behind filler
// packets, the way AmneziaWG clients do towards normal WireGuard servers
// (Jc/Jmin/Jmax and I1-I5; the packets of WireGuard itself stay unchanged).
//
// A WireGuard connection starts with a packet of 148 bytes that begins with
// 01 00 00 00. A filter that judges a UDP flow by its first packets sees the
// filler instead. The server drops the filler: it is no valid WireGuard
// message. Against a filter that looks at every packet, or that blocks UDP or
// the port, this does nothing.
//
// The code is our own: a conn.Bind around the real one. Filler goes out only
// when wireguard-go sends a handshake initiation, through the same socket (so
// with the same firewall mark, interface binding and source port), and never
// for keepalives or data. wireguard-go sends at most one initiation per peer
// in 5 seconds and gives up after 90 seconds without an answer; a dead server
// therefore gets a bounded trickle, not a flood.
package disguise

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
)

const (
	// maxCount caps the random packets per handshake. AmneziaWG recommends 4
	// to 12; its limit of 128 would be up to 180 kB for every retry.
	maxCount = 16
	// ipv6Payload is what fits into the smallest IPv6 path (1280 - 40 - 8).
	ipv6Payload = 1280 - 48
	// wgOverhead is what WireGuard adds to a packet inside the tunnel.
	wgOverhead = device.MessageTransportSize
)

// Params says what to send before a handshake.
type Params struct {
	Count, Min, Max int            // random packets and their size
	First           []wgconf.Decoy // sent before them
}

// The defaults: the values of WG Tunnel's compatibility mode, and first a
// STUN binding request (what a call or a video chat starts with).
var (
	defaults = Params{Count: 6, Min: 10, Max: 50, First: []wgconf.Decoy{stun}}
	stun     = func() wgconf.Decoy {
		d, err := wgconf.ParseDecoy("<b 0x000100002112a442><r 12>")
		if err != nil {
			panic(err)
		}
		return d
	}()
)

// For gives the filler for a tunnel: the values of its file if it brings any
// (Jc or I1-I5), else the defaults. mtu is the tunnel's: no filler packet is
// larger than the data packets the tunnel sends anyway, so none needs
// fragments where those do not. notes says what was cut down (for the log;
// never the contents).
func For(c *wgconf.Config, mtu int) (p Params, notes []string) {
	p = defaults
	if a := c.Amnezia; a != nil && (a.Jc > 0 || len(a.I) > 0) {
		p = Params{Count: a.Jc, Min: a.Jmin, Max: a.Jmax, First: a.I}
		if p.Max == 0 {
			p.Min, p.Max = defaults.Min, defaults.Max
		}
	}
	if p.Count > maxCount {
		notes = append(notes, fmt.Sprintf("Jc %d reduced to %d", p.Count, maxCount))
		p.Count = maxCount
	}
	limit := mtu + wgOverhead
	if p.Max > min(limit, ipv6Payload) {
		notes = append(notes, fmt.Sprintf("Jmax %d reduced to %d", p.Max, min(limit, ipv6Payload)))
		p.Max = min(limit, ipv6Payload)
	}
	p.Min = min(p.Min, p.Max)
	var first []wgconf.Decoy
	for _, d := range p.First {
		if d.Len() > limit {
			notes = append(notes, fmt.Sprintf("a signature packet (I1-I5) of %d bytes left out, at most %d fit", d.Len(), limit))
			continue
		}
		first = append(first, d)
	}
	p.First = first
	return p, notes
}

// packets makes the filler for one handshake.
func (p Params) packets() [][]byte {
	out := make([][]byte, 0, len(p.First)+p.Count)
	for _, d := range p.First {
		out = append(out, d.Bytes())
	}
	for range p.Count {
		n := p.Min
		if p.Max > p.Min {
			r, err := rand.Int(rand.Reader, big.NewInt(int64(p.Max-p.Min+1)))
			if err == nil {
				n += int(r.Int64())
			}
		}
		b := make([]byte, n)
		rand.Read(b)
		out = append(out, b)
	}
	return out
}

// Wrap puts the filler in front of b. The result implements
// conn.BindSocketToInterface (Windows: pin to the physical interface) and
// conn.PeekLookAtSocketFd (Android) exactly if b does.
func Wrap(b conn.Bind, p Params) conn.Bind {
	w := &bind{Bind: b, p: p}
	pin, isPin := b.(conn.BindSocketToInterface)
	peek, isPeek := b.(conn.PeekLookAtSocketFd)
	switch {
	case isPin && isPeek:
		return struct {
			*bind
			conn.BindSocketToInterface
			conn.PeekLookAtSocketFd
		}{w, pin, peek}
	case isPin:
		return struct {
			*bind
			conn.BindSocketToInterface
		}{w, pin}
	case isPeek:
		return struct {
			*bind
			conn.PeekLookAtSocketFd
		}{w, peek}
	}
	return w
}

type bind struct {
	conn.Bind // Close, SetMark, ParseEndpoint and BatchSize are its own
	p         Params
}

// Open: wireguard-go remembers the local address a packet came in on and
// sends its answers from there (on kernels without UDP GRO). When the default route moves it forgets that
// address, but only for its own bind type (device/sticky_linux.go). Behind
// this wrapper a tunnel would hold on to the address of the old network until
// a timeout, so the address is not remembered at all: the kernel picks the
// source for each packet, by the routes of that moment.
func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil || !conn.StdNetSupportsStickySockets {
		return fns, actual, err
	}
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		out[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(bufs, sizes, eps)
			for j := range n {
				if sizes[j] > 0 && eps[j] != nil {
					eps[j].ClearSrc()
				}
			}
			return n, err
		}
	}
	return out, actual, nil
}

// Send implements conn.Bind. Filler that cannot be sent is no reason to hold
// back the handshake: its own error counts.
func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, p := range bufs {
		if isInitiation(p) {
			for _, f := range b.p.packets() { // one by one: the sizes differ
				if b.Bind.Send([][]byte{f}, ep) != nil {
					break
				}
			}
			break
		}
	}
	return b.Bind.Send(bufs, ep)
}

func isInitiation(p []byte) bool {
	return len(p) == device.MessageInitiationSize && binary.LittleEndian.Uint32(p) == device.MessageInitiationType
}
