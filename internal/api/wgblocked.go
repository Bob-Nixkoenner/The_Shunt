package api

import "github.com/Bob-Nixkoenner/the_shunt/internal/check"

// WireGuardBlocked is the notice for a tunnel with health.Report.MaybeBlocked
// (the Android app has the same text in its tunnel card).
func WireGuardBlocked(tunnel string) check.Finding {
	return check.Note("wg.blocked", "Tunnel “{tunnel}”: the server does not answer although the network works. This network possibly blocks WireGuard or UDP (or the server is off). What can help: port 443/udp at the server, OpenVPN over TCP, or Tor.", "tunnel", tunnel)
}
