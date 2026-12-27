package splitstack

import (
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// gateBind is the UDP socket of a WireGuard tunnel whose packets can be held
// back for a moment (wgproof.go): the server answers a handshake at the
// address of the last valid packet, and with a busy tunnel that is the
// tunnel's own by the time the answer is made. The packets wait, none is lost.
type gateBind struct {
	conn.Bind
	mu   sync.Mutex
	gate chan struct{} // closed = open; nil = never held
}

func (b *gateBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	g := b.gate
	b.mu.Unlock()
	if g != nil {
		<-g
	}
	return b.Bind.Send(bufs, ep)
}

// hold keeps packets back until release (which may be called twice). Closing
// or re-opening the socket waits for held packets too: hold it for a second at most.
func (b *gateBind) hold() (release func()) {
	g := make(chan struct{})
	b.mu.Lock()
	b.gate = g
	b.mu.Unlock()
	return sync.OnceFunc(func() { close(g) })
}
