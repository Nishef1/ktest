package main

import (
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

func (m *warpManager) automaticWARPDiscovery() bool {
	return !m.diagnosis && (m.o.mode == ModeAether || m.o.mode == ModeWindscribeAether) &&
		(m.o.aetherMethod == "" || m.o.aetherMethod == "auto")
}

// Use the native fast scan for the first automatic sweep, then revisit every
// candidate with its full configured scan. This changes only launch arguments:
// stored measurements, profile IDs and assigned ports keep the original profile.
func (m *warpManager) discoveryProfile(p aetherProfile) aetherProfile {
	if !m.automaticWARPDiscovery() || m.failedSweeps > 0 {
		return p
	}
	return aether.QuickScanProfile(p)
}

func recoveryProfilesFirst(profiles []aetherProfile, history networkProfile, mode ConnectionMode) []aetherProfile {
	ranked := measuredProfilesFirst(profiles, history, mode)
	var proven, unknown, failed []aetherProfile
	for _, p := range ranked {
		r, ok := history.Results[tlsshape.HistoryKey(p)]
		switch {
		case ok && time.Since(r.Checked) <= networkCacheTTL && time.Until(r.Checked) <= time.Minute && measurementScore(r, mode) < 1e12:
			proven = append(proven, p)
		case ok && time.Since(r.Checked) < 10*time.Minute && time.Until(r.Checked) <= time.Minute:
			failed = append(failed, p)
		default:
			unknown = append(unknown, p)
		}
	}
	var diverse, variants []aetherProfile
	seen := map[string]bool{}
	for _, p := range unknown {
		method := p.Method()
		if p.Has("-6") {
			method += "/ipv6"
		}
		if p.LocalCarrier() {
			method += "/local"
		} else if p.ExitNode() != "" {
			method += "/exit-node"
		}
		if seen[method] {
			variants = append(variants, p)
			continue
		}
		seen[method] = true
		diverse = append(diverse, p)
	}
	diverse = aether.IndependentProfilesFirst(diverse)
	return append(append(append(proven, diverse...), variants...), failed...)
}

func (m *warpManager) remainingProfiles() []int {
	var indices []int
	for i, p := range m.profs {
		if !m.attempted[p.ID()] {
			indices = append(indices, i)
		}
	}
	return indices
}

func (m *warpManager) recoveryDelay() time.Duration {
	if len(m.remainingProfiles()) > 0 {
		return time.Second
	}
	m.attempted = nil
	m.failedSweeps++
	switch m.failedSweeps {
	case 1:
		return 30 * time.Second
	case 2:
		return time.Minute
	default:
		return 2 * time.Minute
	}
}

func (m *warpManager) resetRecovery() {
	m.attempted = nil
	m.failedSweeps = 0
}
