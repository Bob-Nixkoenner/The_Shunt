package doh

import "net/netip"

// servers are addresses of public resolvers that serve DNS and nothing else
// (at most a page about the resolver itself), so port 443 there is DNS over
// HTTPS. Apps and browsers know these by heart and need no name for them.
// Left out on purpose: DoH services on addresses shared with websites, such
// as cloudflare-dns.com on Cloudflare's CDN (Hosts blocks those by name).
var servers = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range []string{
		// Google
		"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
		// Cloudflare, also "malware" and "family"
		"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
		"1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002",
		"1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",
		// Quad9
		"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
		"9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10",
		"9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11",
		// AdGuard
		"94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
		// OpenDNS
		"208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
	} {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}()

// IsServer: a is a well-known public resolver and hosts nothing else.
func IsServer(a netip.Addr) bool { return servers[a.Unmap()] }
