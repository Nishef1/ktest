package mobilebridge

import (
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestFastWithoutWARPKeepsOnlyTor(t *testing.T) {
	got := torOnly([]aether.Profile{
		{Label: "MASQUE H3", Args: []string{"--masque"}},
		{Label: "Tor-only", Args: []string{"--tor-only"}},
		{Label: "WireGuard", Args: []string{"--wg"}},
	})
	if len(got) != 1 || got[0].Label != "Tor-only" {
		t.Fatalf("kept %v", got)
	}
}
