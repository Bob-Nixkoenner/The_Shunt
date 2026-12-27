package splitstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Proof that a tunnel's own server answers at an address: one WireGuard
// handshake initiation, and a response only the holder of the server's
// private key (and the preshared key) can make. Whoever copies the name of a
// Wi-Fi cannot answer.
//
// What it does not prove is where the server is: a hostile Wi-Fi that uses
// the home network's address range and knows the server's public address can
// pass the packets on to it over the internet, and would be taken for home.
// That takes time a home network does not need, so a slow answer does not
// count (proofMaxRTT). It raises the bar, it is no proof of the place: a relay
// close to the home over fast lines can be quick enough.
//
// Only the first half of the handshake is done and no data is sent: the
// server keeps the session of a running tunnel with the same key. It does
// send to the address of the last valid packet though. The caller lets a
// running tunnel speak up afterwards (nudge), and a busy tunnel has to be
// quiet meanwhile, or the answer goes to its socket (gateBind).

var (
	proofMaxRTT = 30 * time.Millisecond
	proofWait   = 150 * time.Millisecond // for one answer
	proofGap    = 50 * time.Millisecond  // servers take at most 50 initiations a second
)

const proofTries = 5

var (
	errNoProof   = errors.New("no answer")
	errSlowProof = errors.New("the answer took too long")
)

// proveServer asks the server of c for a handshake over nc and returns the
// time of the quickest answer. errNoProof: nobody with the key answered;
// errSlowProof: every answer took longer than proofMaxRTT. hold (or nil) keeps
// the running tunnel quiet from the second try on.
func proveServer(ctx context.Context, c *wgconf.Config, nc net.Conn, hold func() (release func())) (time.Duration, error) {
	if len(c.Peers) == 0 {
		return 0, errors.New("no [Peer] in the file")
	}
	p := c.Peers[0]
	// wireguard-go's own handshake code; the device never goes up, it has no
	// socket and sends nothing by itself
	dev := device.NewDevice(newIdleTUN(), conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer dev.Close()
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\n", hex.EncodeToString(c.PrivateKey[:]), hex.EncodeToString(p.PublicKey[:]))
	if !p.PresharedKey.IsZero() {
		uapi += fmt.Sprintf("preshared_key=%s\n", hex.EncodeToString(p.PresharedKey[:]))
	}
	if err := dev.IpcSet(uapi); err != nil {
		return 0, err
	}
	peer := dev.LookupPeer(device.NoisePublicKey(p.PublicKey))
	if peer == nil {
		return 0, errors.New("the server has the tunnel's own key")
	}
	defer context.AfterFunc(ctx, func() { nc.Close() })()
	best := time.Duration(0)
	for i := 0; i < proofTries && ctx.Err() == nil; i++ {
		if i == 1 && hold != nil {
			defer hold()()
		}
		if i > 0 {
			time.Sleep(proofGap) // also for what the tunnel has on the way
		}
		rtt, ok := askHandshake(dev, peer, p.PublicKey, nc)
		if ok && (best == 0 || rtt < best) {
			best = rtt
		}
		if ok && rtt <= proofMaxRTT {
			return rtt, nil
		}
	}
	if best > 0 {
		return best, errSlowProof
	}
	return 0, errNoProof
}

// askHandshake sends one initiation and waits for the valid response to it.
func askHandshake(dev *device.Device, peer *device.Peer, server wgconf.Key, nc net.Conn) (time.Duration, bool) {
	m, err := dev.CreateMessageInitiation(peer)
	if err != nil {
		return 0, false
	}
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, m); err != nil || b.Len() != device.MessageInitiationSize {
		return 0, false
	}
	msg := b.Bytes()
	// mac1: without it the server does not even look at the packet; mac2 (the
	// cookie of a server under load) stays zero
	key := blake2s.Sum256(append([]byte(device.WGLabelMAC1), server[:]...))
	mac, err := blake2s.New128(key[:])
	if err != nil {
		return 0, false
	}
	body := len(msg) - 2*blake2s.Size128
	mac.Write(msg[:body])
	mac.Sum(msg[body:body])

	sent := time.Now()
	if _, err := nc.Write(msg); err != nil {
		time.Sleep(proofGap) // e.g. "connection refused" for the try before
		return 0, false
	}
	nc.SetReadDeadline(sent.Add(proofWait))
	buf := make([]byte, 2048)
	for {
		n, err := nc.Read(buf)
		if err != nil {
			return 0, false
		}
		rtt := time.Since(sent)
		var r device.MessageResponse
		if n != device.MessageResponseSize || binary.Read(bytes.NewReader(buf[:n]), binary.LittleEndian, &r) != nil {
			continue
		}
		if dev.ConsumeMessageResponse(&r) == peer { // a late response to an earlier try does not fit
			return rtt, true
		}
	}
}

// idleTUN is a TUN device without packets.
type idleTUN struct {
	once   sync.Once
	closed chan struct{}
	events chan tun.Event
}

func newIdleTUN() *idleTUN {
	return &idleTUN{closed: make(chan struct{}), events: make(chan tun.Event)}
}

func (t *idleTUN) File() *os.File                         { return nil }
func (t *idleTUN) Read([][]byte, []int, int) (int, error) { <-t.closed; return 0, os.ErrClosed }
func (t *idleTUN) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (t *idleTUN) MTU() (int, error)                      { return 1280, nil }
func (t *idleTUN) Name() (string, error)                  { return "proof", nil }
func (t *idleTUN) Events() <-chan tun.Event               { return t.events }
func (t *idleTUN) BatchSize() int                         { return 1 }
func (t *idleTUN) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}
