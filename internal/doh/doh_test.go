package doh

import (
	"net/netip"
	"testing"
)

func TestUnwanted(t *testing.T) {
	for name, want := range map[string][2]bool{ // {blockDoH off, on}
		"use-application-dns.net": {true, true},
		"dns.google":              {false, true},
		"x.cloudflare-dns.com":    {false, true},
		"example.com":             {false, false},
		"notdns.google.example":   {false, false},
	} {
		if Unwanted(name, false) != want[0] || Unwanted(name, true) != want[1] {
			t.Errorf("%s", name)
		}
	}
}

func TestIsServer(t *testing.T) {
	for a, want := range map[string]bool{
		"8.8.8.8": true, "::ffff:1.1.1.1": true, "2620:fe::fe": true,
		"104.16.249.249": false, "142.250.74.78": false, "192.168.178.1": false, // CDN, google.com, LAN
	} {
		if IsServer(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
}
