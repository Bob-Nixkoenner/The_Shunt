package splitstack

import (
	"context"
	"time"
)

// A tunnel that fails to start (typically: the VPN comes up while the device
// is offline, so the endpoint's name does not resolve) gets a stand-in with
// the reason: it is not reachable, so its apps are blocked. This loop makes
// it again, with growing gaps and at once when the network changes, and swaps
// it in when it is up; at no moment is the slot empty or its route direct.
//
// Sleeping tunnels are not its business: each new connection tries to wake
// them (ondemand.go). Neither are Tor, Tailscale and OpenVPN without via:
// starting those needs no network, they connect and retry on their own.

// Gaps between two tries (vars for the tests).
var (
	retryFirst = 5 * time.Second
	retryMax   = time.Minute
)

// failedTunnel is a tunnel the loop still has to bring up.
type failedTunnel struct {
	conf     tunnelConf
	maySleep bool
}

// startTunnel makes a tunnel of the config, inbound listeners included. With
// an error the tunnel is the stand-in for its slot, never nil.
func (e *Engine) startTunnel(ctx context.Context, t tunnelConf, maySleep bool) (*wgTunnel, error) {
	var wt *wgTunnel
	var err error
	switch {
	case t.Type == typeOpenVPN:
		wt, err = e.newOVPNTunnel(t, e.mtu)
	case t.Type == typeTailscale:
		wt, err = e.newTSTunnel(t)
	case t.Type == typeTor:
		wt, err = e.newTorWT(t)
	case t.Via != "":
		wt, err = e.newWGVia(ctx, t, e.mtu)
	default:
		wt, err = newWGTunnel(ctx, t.Name, t.Conf, e.resolver(), e.o.NewBind(), e.o.BindUp, e.mtu, e.disguise(t.Name, t.Disguise))
		if wt != nil && maySleep {
			wt.lazy, wt.lazyConf, wt.disguise = true, t.Conf, t.Disguise
			wt.use()
		}
	}
	if err != nil {
		if wt == nil {
			wt = &wgTunnel{name: t.Name}
		}
		wt.ovpnConf.Type = t.Type
		wt.tsType = t.Type == typeTailscale
		wt.torType = t.Type == typeTor
		wt.err = err.Error()
		return wt, err
	}
	if t.Type != typeOpenVPN { // that one opens them when it is connected (ovpnInbound)
		wt.stopInbound = e.startInbound(wt.net, confAddrs(wt.conf), t)
	}
	return wt, nil
}

// retryable: whether a tunnel that failed may come up later. A broken file
// or a carrier of the wrong type stays broken until the config changes.
func (e *Engine) retryable(t tunnelConf, all []tunnelConf) bool {
	switch t.Type {
	case typeWireGuard:
		if c, err := parseWG(t.Conf); err != nil || len(c.Peers) == 0 || len(c.Addresses) == 0 {
			return false
		}
	case typeOpenVPN:
		if _, _, err := checkOpenVPN(t.Conf); err != nil || t.Via == "" || e.ovpnExe == "" {
			return false
		}
	default:
		return false
	}
	if t.Via == "" {
		return true
	}
	for _, o := range all {
		if o.Name == t.Via {
			return o.Type == typeWireGuard
		}
	}
	return false
}

// kickRetry makes the loop try now (the network changed).
func (e *Engine) kickRetry() {
	select {
	case e.retryKick <- struct{}{}:
	default: // already pending, or no loop
	}
}

// retryLoop runs until every tunnel in failed is up or the engine stops.
func (e *Engine) retryLoop(ctx context.Context, failed []failedTunnel) {
	defer close(e.retryDone)
	wait := retryFirst
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for len(failed) > 0 {
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-e.retryKick:
			wait, kicked = retryFirst, true
		case <-timer.C:
			wait = min(wait*2, retryMax)
		}
		failed = e.retryTunnels(ctx, failed, kicked)
		timer.Reset(wait)
	}
}

// retryTunnels tries each failed tunnel once and returns those still down.
// The order is that of the start: a carrier comes before the tunnels inside
// it, so both come up in one round. say: log failures (not on every timer).
func (e *Engine) retryTunnels(ctx context.Context, failed []failedTunnel, say bool) (still []failedTunnel) {
	for i, f := range failed {
		if ctx.Err() != nil || len(e.retryKick) > 0 { // the network changed meanwhile: start over on the new one
			return append(still, failed[i:]...)
		}
		old := e.tunnel(f.conf.Name)
		wt, err := e.startTunnel(ctx, f.conf, f.maySleep)
		if err == nil { // a new userspace tunnel starts at zero: count from the first byte
			e.book.Observe(f.conf.Name, 0, 0, time.Now())
		}
		if !e.swapTunnel(old, wt) {
			return nil // stopped
		}
		old.close() // an OpenVPN stand-in may hold relays
		if err != nil {
			if say {
				e.logf("tunnel %s: still down: %v", f.conf.Name, err)
			}
			still = append(still, f)
			continue
		}
		e.logf("tunnel %s: started after an earlier failure", f.conf.Name)
	}
	return still
}
