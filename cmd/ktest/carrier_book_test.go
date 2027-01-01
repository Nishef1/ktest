package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestTheGatewayInUseIsReadFromTheCore(t *testing.T) {
	for line, want := range map[string]string{
		"[+] using cloudflare edge 162.159.199.1:4500":             "162.159.199.1",
		"[+] selected WireGuard endpoint 188.114.97.9:2408 (30ms)": "188.114.97.9",
		"[*] verifying cached gateway [2606:4700:103::1]:443 now":  "2606:4700:103::1",
	} {
		if got, ok := aetherGateway(line); !ok || got.String() != want {
			t.Errorf("%q: %v", line, got)
		}
	}
	if _, ok := aetherGateway("socks5 server listening on 127.0.0.1:10830"); ok {
		t.Error("a local listener was taken for a gateway")
	}
	var book carrierBook
	first, second := netip.MustParseAddr("188.114.97.9"), netip.MustParseAddr("188.114.97.10")
	book.add(first, second, first)
	if got := book.list(); !slices.Equal(got, []netip.Addr{second, first}) {
		t.Fatal(got)
	}
}
