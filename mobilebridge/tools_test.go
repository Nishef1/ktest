package mobilebridge

import "testing"

func TestToolsRejectInvalidInputBeforeNetworkWork(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		provider string
		family   string
		budget   int
	}{
		{"unknown", "ipv4", 30},
		{"cloudflare", "ipv4", -1},
		{"cloudflare", "auto", 30},
	} {
		if err := StartCDNScanToFileFamily(tc.provider, tc.family, tc.budget, dir); err == nil {
			t.Fatalf("invalid scan accepted: %+v", tc)
		}
	}
	if _, err := DiagnoseNetwork("https://example.com", "udp"); err == nil {
		t.Fatal("invalid diagnosis network accepted")
	}
	if _, err := TestFronts("https://example.com", "example.com", "example.com", "invalid", 1, false); err == nil {
		t.Fatal("invalid multi-edge plan accepted")
	}
}
