package pathdiag

import (
	"context"
	"testing"
)

type mockFirewallProber struct {
	v6       bool
	snis     map[string]bool
	throttle bool
	udpDrop  bool
}

func (m mockFirewallProber) ProbeIPv6(context.Context) (bool, string) { return m.v6, "mock" }
func (m mockFirewallProber) ProbeSNI(_ context.Context, sni string) (bool, string) {
	return m.snis[sni], "mock"
}
func (m mockFirewallProber) ProbeUploadThrottle(context.Context) (bool, string) {
	return m.throttle, "mock"
}
func (m mockFirewallProber) ProbeUDP15Drop(context.Context) (bool, bool, string) {
	return m.udpDrop, true, "mock"
}

func TestClassifyFirewallProfiles(t *testing.T) {
	tests := []struct {
		name      string
		prober    mockFirewallProber
		wantLabel string
		wantFirst string
	}{
		{
			name: "mci ipv4 whitelist",
			prober: mockFirewallProber{
				snis: map[string]bool{"chatgpt.com": true, "www.cloudflare.com": false},
			},
			wantLabel: "MCI-Whitelist-IPv4",
			wantFirst: "masque-h3 (STUN)",
		},
		{
			name: "mci ipv4 whitelist with udp drop prefers tcp",
			prober: mockFirewallProber{
				snis:    map[string]bool{"chatgpt.com": true, "www.cloudflare.com": false},
				udpDrop: true,
			},
			wantLabel: "MCI-Whitelist-IPv4",
			wantFirst: "masque-h2 + chatgpt.com",
		},
		{
			name: "mci ipv6 blacklist",
			prober: mockFirewallProber{
				v6:       true,
				snis:     map[string]bool{"chatgpt.com": true, "www.cloudflare.com": true},
				throttle: true,
			},
			wantLabel: "MCI-Blacklist-IPv6",
			wantFirst: "oob.0 (IPv6)",
		},
		{
			name: "irancell throttle",
			prober: mockFirewallProber{
				snis:     map[string]bool{"chatgpt.com": true, "www.cloudflare.com": true},
				throttle: true,
			},
			wantLabel: "Irancell-Throttle",
			wantFirst: "F&F",
		},
		{
			name: "udp 15 packet drop",
			prober: mockFirewallProber{
				snis:    map[string]bool{"chatgpt.com": true, "www.cloudflare.com": true},
				udpDrop: true,
			},
			wantLabel: "UDP-15-Packet-Drop",
			wantFirst: "masque-h2 (firefox)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyFirewall(context.Background(), tc.prober)
			if got.Label != tc.wantLabel {
				t.Fatalf("label=%q, want %q", got.Label, tc.wantLabel)
			}
			if len(got.RecommendedPlan) == 0 || got.RecommendedPlan[0].Name != tc.wantFirst {
				t.Fatalf("first recommendation=%+v, want %q", got.RecommendedPlan, tc.wantFirst)
			}
		})
	}
}
