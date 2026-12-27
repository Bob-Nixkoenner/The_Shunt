package splitstack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNS over TCP to the VPN's DNS address, or to any server for apps whose
// queries are redirected (apps use it for long answers; an
// app could also use it to get around the filter). Each query is taken out
// of the stream and goes the same way as one over UDP (relayDNS): filter,
// domain rules, the route's DNS servers one after the other.

// maxDNSPipelined is how many queries of one connection are worked on at a time.
const maxDNSPipelined = 32

// dnsStream makes DNS over TCP look like datagrams: every Read and Write is
// one message, the length in front of it is handled here.
type dnsStream struct {
	net.Conn
	wmu    sync.Mutex
	cancel context.CancelFunc // called by Close, may be nil
}

func (c *dnsStream) Read(b []byte) (int, error) {
	var l [2]byte
	if _, err := io.ReadFull(c.Conn, l[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n > len(b) {
		return 0, io.ErrShortBuffer
	}
	return io.ReadFull(c.Conn, b[:n])
}

func (c *dnsStream) Write(b []byte) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("dns message too long")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.SetWriteDeadline(time.Now().Add(dnsIdle)) // an app that does not read must not hold us
	if _, err := c.Conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *dnsStream) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return c.Conn.Close()
}

// dialDNS opens a connection to DNS server s (the VPN's own DNS address: the
// first server of the route) on the route of f, over the transport the app
// used: a long answer fits TCP only. One Read or Write is one message.
func (e *Engine) dialDNS(ctx context.Context, f *flow, s netip.Addr) (net.Conn, error) {
	if s == e.dns {
		s = e.awakeDNSServers(f.route)[0]
	}
	u := *f // dialTo notes things in the flow, and queries run side by side
	if s == torDNS {
		u.proto = 17 // Tor resolves names itself, there is no server to talk TCP to
	}
	c, err := e.dialTo(ctx, &u, netip.AddrPortFrom(s, 53))
	if err != nil || u.proto != 6 {
		return c, err
	}
	return &dnsStream{Conn: c}, nil
}

// awakeDNSServers is dnsServers after waking the route's tunnel: a sleeping
// one does not know its own servers.
func (e *Engine) awakeDNSServers(route string) []netip.Addr {
	if name, ok := strings.CutPrefix(route, tunnelPref); ok {
		if t := e.tunnel(name); t != nil && t.dormant {
			e.wake(name)
		}
	}
	return e.dnsServers(route)
}

// relayDNSTCP answers the queries of one TCP connection until the app closes
// it or asks nothing for dnsIdle.
func (e *Engine) relayDNSTCP(ctx context.Context, f *flow, in *dnsStream) {
	defer in.Close()
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxDNSPipelined)
	buf := make([]byte, 65535)
	for {
		in.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := in.Read(buf)
		if err != nil {
			var ne net.Error
			if err != io.EOF && !(errors.As(err, &ne) && ne.Timeout()) {
				in.Close() // cut (panic, new rules) or reset: ask no more servers
			}
			break // EOF: the app may have closed only its sending side and still wait
		}
		arrived := time.Now()
		query := append([]byte(nil), buf[:n]...)
		q := new(dns.Msg)
		if q.Unpack(query) != nil || q.Response || len(q.Question) != 1 {
			in.Close() // not to be read means not to be filtered: goes nowhere
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			e.answerDNSTCP(ctx, f, q, query, arrived, in)
		}()
	}
	wg.Wait()
}

func (e *Engine) answerDNSTCP(ctx context.Context, f *flow, q *dns.Msg, query []byte, arrived time.Time, in net.Conn) {
	if e.filterDNS(f, q, in) {
		return
	}
	name := q.Question[0].Name
	e.observeQuery(f.app, name, q.Question[0].Qtype)
	if r := e.domainRule(f.app, name); r != nil {
		e.resolveForRule(f, r, query, in)
		return
	}
	if e.resolveAsked(f, name, query, arrived, in) {
		return
	}
	servers := e.awakeDNSServers(f.route)
	for i, s := range servers {
		wait := dnsRetryAfter
		if i == len(servers)-1 {
			wait = dialTimout // nobody left to ask: give a slow tunnel its time
		}
		if b, ok := e.askServer(ctx, f, s, query, q.Id, wait); ok {
			e.observeAnswer(b)
			in.Write(b)
			return
		}
		if ctx.Err() != nil {
			return // cut meanwhile
		}
	}
	answerRcode(in, q, dns.RcodeServerFailure)
}

// answerRcode answers a query with nothing but a code.
func answerRcode(in net.Conn, q *dns.Msg, rcode int) {
	r := new(dns.Msg)
	r.SetRcode(q, rcode)
	if b, err := r.Pack(); err == nil {
		in.Write(b)
	}
}
