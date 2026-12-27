// Package netstack is the userspace network (gVisor) behind a tunnel: a
// tun.Device for the tunnel's side and a Net to dial and listen on.
//
// It replaces golang.zx2c4.com/wireguard/tun/netstack (MIT, WireGuard LLC),
// whose names and behaviour it keeps, for one reason: there Close closes the
// channel the connections hand their packets over on, so a connection that
// writes at that moment ends the process ("send on closed channel"; also in
// the upstream version of 2026-10-24). A tunnel of ours closes while others go
// on: when it falls asleep, is replaced or loses its server. Here no channel
// with senders is ever closed: Close sets a signal that both sides watch.
package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nicID = 1

// device is the tunnel's side: Read gives the packets the connections send,
// Write takes the ones that arrive.
type device struct {
	ep      *channel.Endpoint
	stack   *stack.Stack
	notify  *channel.NotificationHandle
	mtu     int
	events  chan tun.Event    // only CreateNetTUN sends
	packets chan *buffer.View // never closed, see closed
	closed  context.Context   // done once Close was called
	close   context.CancelFunc
	once    sync.Once
}

// Net is the side to dial and listen on.
type Net struct {
	stack  *stack.Stack
	closed context.Context // the device's
	dns    []netip.Addr
	v4, v6 bool
}

// CreateNetTUN makes a network with these local addresses; dnsServers
// (reached through it) resolve the names given to Net.DialContext.
func CreateNetTUN(local, dnsServers []netip.Addr, mtu int) (tun.Device, *Net, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	})
	d := &device{
		ep: channel.New(1024, uint32(mtu), ""), stack: s, mtu: mtu,
		events: make(chan tun.Event, 1), packets: make(chan *buffer.View),
	}
	d.closed, d.close = context.WithCancel(context.Background())
	d.notify = d.ep.AddNotify(d)
	n := &Net{stack: s, closed: d.closed, dns: dnsServers}
	if err := n.setup(d.ep, local); err != nil {
		d.Close()
		return nil, nil, err
	}
	d.events <- tun.EventUp
	return d, n, nil
}

func (n *Net) setup(ep stack.LinkEndpoint, local []netip.Addr) error {
	sack := tcpip.TCPSACKEnabled(true) // off by default
	if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("could not enable TCP SACK: %v", err)
	}
	if err := n.stack.CreateNIC(nicID, ep); err != nil {
		return fmt.Errorf("CreateNIC: %v", err)
	}
	for _, ip := range local {
		fa, proto := fullAddr(netip.AddrPortFrom(ip, 0))
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: fa.Addr.WithPrefix()}
		if err := n.stack.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("AddProtocolAddress(%v): %v", ip, err)
		}
		n.v4, n.v6 = n.v4 || ip.Is4(), n.v6 || ip.Is6()
	}
	if n.v4 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	}
	if n.v6 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	return nil
}

func (d *device) Name() (string, error)    { return "go", nil }
func (d *device) File() *os.File           { return nil }
func (d *device) Events() <-chan tun.Event { return d.events }
func (d *device) MTU() (int, error)        { return d.mtu, nil }
func (d *device) BatchSize() int           { return 1 }

func (d *device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.closed.Done():
		return 0, os.ErrClosed
	default:
	}
	select {
	case <-d.closed.Done():
		return 0, os.ErrClosed
	case v := <-d.packets:
		defer v.Release()
		n, err := v.Read(bufs[0][offset:])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (d *device) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch p[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			return 0, syscall.EAFNOSUPPORT
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		d.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

// WriteNotify runs on the goroutine of the connection that sent a packet and
// hands it to Read: the connection waits for the tunnel to take it. gVisor
// may call it even after Close has removed the notification.
func (d *device) WriteNotify() {
	pkt := d.ep.Read()
	if pkt == nil {
		return
	}
	v := pkt.ToView()
	pkt.DecRef()
	select {
	case d.packets <- v:
	case <-d.closed.Done():
		v.Release()
	}
}

// Close ends the network and every connection in it. It may be called at any
// time, also while connections write.
func (d *device) Close() error {
	d.once.Do(func() {
		// first the signal: a connection waiting in WriteNotify holds its lock,
		// which stack.Close needs, and the reader may be gone already
		d.close()
		d.stack.RemoveNIC(nicID)
		d.stack.Close()
		d.ep.RemoveNotify(d.notify)
		d.ep.Close()
		close(d.events)
	})
	return nil
}

func fullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv6.ProtocolNumber
	if ap.Addr().Is4() {
		proto = ipv4.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, proto
}

func (n *Net) DialContextTCPAddrPort(ctx context.Context, ap netip.AddrPort) (*gonet.TCPConn, error) {
	// a dial that begins while the network closes is not among the
	// connections Close ends: it would wait for an answer until ctx ends
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(n.closed, cancel)()
	fa, proto := fullAddr(ap)
	return gonet.DialContextTCP(ctx, n.stack, fa, proto)
}

func (n *Net) ListenTCPAddrPort(ap netip.AddrPort) (*gonet.TCPListener, error) {
	fa, proto := fullAddr(ap)
	return gonet.ListenTCP(n.stack, fa, proto)
}

// DialUDPAddrPort: laddr or raddr may be the zero value (any / not connected).
func (n *Net) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	var l, r *tcpip.FullAddress
	var proto tcpip.NetworkProtocolNumber
	if laddr.IsValid() {
		fa, p := fullAddr(laddr)
		l, proto = &fa, p
	}
	if raddr.IsValid() {
		fa, p := fullAddr(raddr)
		r, proto = &fa, p
	}
	return gonet.DialUDP(n.stack, l, r, proto)
}

func (n *Net) ListenUDPAddrPort(laddr netip.AddrPort) (*gonet.UDPConn, error) {
	return n.DialUDPAddrPort(laddr, netip.AddrPort{})
}

// DialContext dials "tcp" or "udp" to host:port; a name is resolved by the
// network's own DNS servers, never outside the tunnel.
func (n *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}
	fail := func(err error) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("%s: %w", address, err)}
	}
	host, p, err := net.SplitHostPort(address)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return fail(errors.New("port must be numeric"))
	}
	addrs, err := n.lookup(ctx, host)
	if err != nil {
		return fail(err)
	}
	err = errors.New("no suitable address")
	for _, a := range addrs {
		ap := netip.AddrPortFrom(a, uint16(port))
		var c net.Conn
		if network == "tcp" {
			c, err = n.DialContextTCPAddrPort(ctx, ap)
		} else {
			c, err = n.DialUDPAddrPort(netip.AddrPort{}, ap)
		}
		if err == nil {
			return c, nil
		}
	}
	return fail(err)
}

// lookup returns the addresses of host in the families the network has,
// IPv6 first (as upstream).
func (n *Net) lookup(ctx context.Context, host string) (addrs []netip.Addr, err error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	fqdn := strings.TrimSuffix(host, ".") + "." // no search domains of the machine
	err = errors.New("no DNS server")
	for _, server := range n.dns {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			ap := netip.AddrPortFrom(server, 53)
			if strings.HasPrefix(network, "tcp") {
				return n.DialContextTCPAddrPort(ctx, ap)
			}
			return n.DialUDPAddrPort(netip.AddrPort{}, ap)
		}}
		var ips []netip.Addr
		if ips, err = r.LookupNetIP(ctx, "ip", fqdn); err != nil {
			continue
		}
		var v4 []netip.Addr
		for _, a := range ips {
			if a = a.Unmap(); a.Is4() && n.v4 {
				v4 = append(v4, a)
			} else if a.Is6() && n.v6 {
				addrs = append(addrs, a)
			}
		}
		return append(addrs, v4...), nil
	}
	return nil, err
}
