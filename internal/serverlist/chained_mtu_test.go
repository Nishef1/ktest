package serverlist

import (
	"encoding/json"
	"testing"
)

func TestWireGuardBehindAnotherConnectionUsesSmallerPackets(t *testing.T) {
	server := Server{Protocol: "wireguard", Address: "192.0.2.1", Port: 443, Secret: "k", PublicKey: "p", MTU: 1420, Local: []string{"10.0.0.2/32"}}
	for name, want := range map[string]struct {
		upstream string
		mtu      int
	}{"direct": {"", 1420}, "through another connection": {"127.0.0.1:1080", chainedWireGuardMTU}} {
		raw, err := ChainConfig([]Entry{{Servers: []Server{server}, Upstream: want.upstream}}, []int{1080}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var built struct {
			Outbounds []struct {
				Protocol string `json:"protocol"`
				Settings struct {
					MTU int `json:"mtu"`
				} `json:"settings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(raw, &built); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, out := range built.Outbounds {
			if out.Protocol == "wireguard" {
				found = true
				if out.Settings.MTU != want.mtu {
					t.Fatalf("%s: MTU %d, want %d", name, out.Settings.MTU, want.mtu)
				}
			}
		}
		if !found {
			t.Fatalf("%s: no WireGuard outbound", name)
		}
	}
}
