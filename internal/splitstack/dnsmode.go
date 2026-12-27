package splitstack

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/doh"
)

// What happens to apps that ask a DNS server of their own (8.8.8.8 built
// into the app, a Pi-hole on the LAN) instead of the VPN's DNS address:
//
//   - allow: nothing, the query goes to that server on the app's route.
//   - redirect: port 53 to any address is answered as if the app had asked
//     the VPN's DNS address (route, filter, domain rules, retries). The
//     answer comes from the address the app asked. Destination rules do not
//     apply to such a query, as for any other DNS query.
//   - block: the app gets no DNS at all, not from the VPN's address either.
//
// Encrypted DNS cannot be answered in another server's name. With redirect
// and block, port 853 (DoT, DoQ) is refused, and so is port 443 of addresses
// that are public resolvers and nothing else (doh.IsServer). DoH on an
// address shared with websites is only caught by name (block_doh).
//
// Panic and route block win over the mode; a pass lifts it.
const (
	DNSAllow    = "allow"
	DNSRedirect = "redirect"
	DNSBlock    = "block"
)

// checkDNSModes validates dns_mode and app_dns. Block for every app is no
// default: it would only be a phone without names.
func checkDNSModes(def string, apps map[string]string) error {
	switch def {
	case "", DNSAllow, DNSRedirect:
	default:
		return fmt.Errorf("dns_mode: %q (allow | redirect)", def)
	}
	for app, m := range apps {
		if app == "" {
			return fmt.Errorf("app_dns: empty app ID")
		}
		switch m {
		case DNSAllow, DNSRedirect, DNSBlock:
		default:
			return fmt.Errorf("app_dns[%s]: %q (allow | redirect | block)", app, m)
		}
	}
	return nil
}

// dnsMode is the mode of an app; without a choice of its own, or with an
// unknown owner, the default for all apps.
func (e *Engine) dnsMode(app string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if m, ok := appRoute(e.appDNS, app); ok && app != "" {
		return m
	}
	if e.dnsDef == "" {
		return DNSAllow
	}
	return e.dnsDef
}

// encryptedDNS: a destination that can only be DNS we cannot answer.
func encryptedDNS(dst netip.AddrPort) bool {
	return dst.Port() == 853 || (dst.Port() == 443 && doh.IsServer(dst.Addr()))
}

// setDNSMode notes the app's mode in a flow that may be DNS. During a pass
// everything is let through; such a flow is cut when the pass ends.
func (e *Engine) setDNSMode(f *flow, now time.Time) {
	if f.dst.Port() != 53 && !encryptedDNS(f.dst) {
		return
	}
	f.dnsMode = e.dnsMode(f.app)
	if f.dnsMode != DNSAllow && e.ov.Passing(now) {
		f.dnsMode, f.pass = DNSAllow, true
	}
}

// dnsRefused: the flow's mode does not let it out at all.
func (f *flow) dnsRefused() bool {
	return f.dnsMode == DNSBlock || (f.dnsMode == DNSRedirect && f.dst.Port() != 53)
}

// dnsStale: the app's mode has changed since the flow started.
func (e *Engine) dnsStale(f *flow) bool {
	return f.dnsMode != "" && !f.pass && f.dnsMode != e.dnsMode(f.app)
}
