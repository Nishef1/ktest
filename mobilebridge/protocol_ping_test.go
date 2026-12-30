package mobilebridge

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestProtocolPingCatalogHasUniqueEntries(t *testing.T) {
	var payload struct {
		Entries []ProtocolEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(ProtocolPingCatalog()), &payload); err != nil {
		t.Fatalf("ProtocolPingCatalog invalid JSON: %v", err)
	}
	if len(payload.Entries) < 15 {
		t.Fatalf("expected full protocol inventory, got %d", len(payload.Entries))
	}
	seen := map[string]bool{}
	for _, e := range payload.Entries {
		if e.ID == "" || e.Label == "" || e.Mode == "" || e.Method == "" {
			t.Fatalf("incomplete entry: %+v", e)
		}
		if seen[e.ID] {
			t.Fatalf("duplicate entry id %q", e.ID)
		}
		seen[e.ID] = true
	}
}

func TestPingEntriesConcurrentSortsAndRespectsIPv6(t *testing.T) {
	entries := []ProtocolEntry{
		{ID: "slow", Label: "Slow", Family: "WARP", Mode: "aether", Method: "masque-h2", IPVersion: "v4"},
		{ID: "fast", Label: "Fast H3", Family: "WARP", Mode: "aether", Method: "masque-h3", IPVersion: "v4"},
		{ID: "v6", Label: "H3 v6", Family: "WARP", Mode: "aether", Method: "masque-h3", IPVersion: "v6"},
		{ID: "dead", Label: "Dead", Family: "Tor", Mode: "tor", Method: "tor-warp", IPVersion: "v4"},
	}
	start := time.Now()
	results := pingEntriesConcurrent(context.Background(), entries, 4, false,
		func(_ context.Context, e ProtocolEntry) ProtocolPingResult {
			time.Sleep(60 * time.Millisecond)
			switch e.ID {
			case "slow":
				return baseResult(e, "reachable", 300, "ok")
			case "fast":
				return baseResult(e, "reachable", 90, "ok")
			default:
				return baseResult(e, "unreachable", -1, "timeout")
			}
		}, nil)
	elapsed := time.Since(start)
	if elapsed > 220*time.Millisecond {
		t.Fatalf("probes did not run concurrently: took %s", elapsed)
	}
	// A ping never claims verification; only a real HTTPS check does.
	if results[0].ID != "fast" || results[0].Verified || results[0].Status != "reachable" {
		t.Fatalf("expected reachable fast H3 first, got %+v", results[0])
	}
	if results[1].ID != "slow" {
		t.Fatalf("expected slow reachable second, got %+v", results[1])
	}
	foundV6Unavail := false
	for _, r := range results {
		if r.ID == "v6" && r.Status == "unavailable" {
			foundV6Unavail = true
		}
	}
	if !foundV6Unavail {
		t.Fatalf("expected v6 unavailable when hasIPv6=false: %+v", results)
	}
}
