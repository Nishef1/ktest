package main

import (
	"testing"
	"time"
)

func TestAnOpenWARPTunnelThatCarriesNothingIsDroppedSoon(t *testing.T) {
	left := 3 * time.Minute
	for name, route := range map[string]struct {
		profile aetherProfile
		left    time.Duration
		want    time.Duration
	}{
		"gool":               {aetherProfile{Args: []string{"--gool"}}, left, warpCarryGrace},
		"little time left":   {aetherProfile{Args: []string{"--gool"}}, 5 * time.Second, 5 * time.Second},
		"psiphon after warp": {aetherProfile{Args: []string{"--masque", "--psiphon"}}, left, left},
		"tor only":           {aetherProfile{Args: []string{"--tor-only"}}, left, left},
	} {
		if got := carryWindow(route.profile, route.left); got != route.want {
			t.Fatalf("%s: %s, want %s", name, got, route.want)
		}
	}
}
