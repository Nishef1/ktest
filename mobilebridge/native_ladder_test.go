package mobilebridge

import (
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

func TestSetPsiphonRegionValidates(t *testing.T) {
	t.Cleanup(func() { _ = SetPsiphonRegion("") })
	if err := SetPsiphonRegion(" de "); err != nil || currentPsiphonRegion() != "DE" {
		t.Fatalf("region = %q, %v", currentPsiphonRegion(), err)
	}
	for _, bad := range []string{"D", "DEU", "1A", "--"} {
		if SetPsiphonRegion(bad) == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := SetPsiphonRegion(""); err != nil || currentPsiphonRegion() != "" {
		t.Fatal("empty region must clear the choice")
	}
}

func TestLadderProfilesAutoIsCDNOnly(t *testing.T) {
	profiles, err := aether.StandaloneProfiles("psiphon", "auto")
	if err != nil || len(profiles) < 2 {
		t.Fatalf("Auto must try several variants: %v, %v", profiles, err)
	}
	if profiles[0].Method() != "psiphon-warp" {
		t.Fatalf("Aether must come first, got %s", profiles[0].Method())
	}
	for _, p := range profiles {
		if m := p.Method(); m != "psiphon-cdn" && m != "psiphon-warp" {
			t.Fatalf("Auto must not use %s", m)
		}
	}
	only, err := aether.StandaloneProfiles("psiphon", "psiphon")
	if err != nil || len(only) != 1 || only[0].Method() != "psiphon" {
		t.Fatalf("explicit method = %v, %v", only, err)
	}
	tor, err := aether.StandaloneProfiles("tor", "auto")
	if err != nil || len(tor) != 1 || !tor[0].Has("--tor-only") {
		t.Fatalf("tor = %v, %v", tor, err)
	}
	if _, err := aether.StandaloneProfiles("tor", "masque-h2"); err == nil {
		t.Fatal("Tor accepted a WARP method")
	}
}

func TestPsiphonWARPPreferenceDefaultIndependent(t *testing.T) {
	SetNativeViaAether(false)
	t.Cleanup(func() { SetNativeViaAether(false) })
	if currentViaAetherFirst() {
		t.Fatal("standalone Psiphon should be first unless WARP-first is explicitly enabled")
	}
	SetNativeViaAether(true)
	if !currentViaAetherFirst() {
		t.Fatal("the user's WARP-first preference was ignored")
	}
}

func TestPsiphonRegionOnlyAppliesToPsiphon(t *testing.T) {
	t.Cleanup(func() { _ = SetPsiphonRegion("") })
	_ = SetPsiphonRegion("NL")
	profiles, _ := aether.StandaloneProfiles("psiphon", "auto")
	if got := aether.WithPsiphonRegion(profiles[0], "NL").Value("--psiphon-region"); got != "NL" {
		t.Fatalf("region flag = %q", got)
	}
	tor, _ := aether.StandaloneProfiles("tor", "auto")
	if aether.WithPsiphonRegion(tor[0], "NL").Has("--psiphon-region") {
		t.Fatal("Tor must not get a Psiphon region")
	}
}

func TestPsiphonAutoSkipsWARPWhenNoKeysExist(t *testing.T) {
	SetNativeViaAether(true)
	t.Cleanup(func() { SetNativeViaAether(false) })
	profiles, err := ladderProfilesForLaunch("psiphon", "auto", t.TempDir())
	if err != nil || len(profiles) == 0 {
		t.Fatalf("no independent Psiphon candidates: %v %v", profiles, err)
	}
	for _, p := range profiles {
		if p.ChainFlag() != "" || p.Method() != "psiphon-cdn" {
			t.Fatalf("auto should not provision WARP before standalone CDN: %v", p.Args)
		}
	}
	// Explicit chain is a deliberate strict choice, not an implicit fallback.
	strict, err := ladderProfilesForLaunch("psiphon", "psiphon-warp", t.TempDir())
	if err != nil || len(strict) == 0 || strict[0].ChainFlag() != "--psiphon" {
		t.Fatalf("explicit WARP first unexpectedly changed protocols: %v %v", strict, err)
	}
	tor, err := ladderProfilesForLaunch("tor", "auto", t.TempDir())
	if err != nil || len(tor) != 1 || !tor[0].Has("--tor-only") {
		t.Fatalf("Tor used WARP preference: %v %v", tor, err)
	}
}

func TestExplicitChainUsesActualTLSSettings(t *testing.T) {
	profiles, err := ladderProfilesForLaunch("psiphon", "psiphon-warp", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	options, err := tlsshape.ParseOptions("firefox", "cloudflare.com", "3-8/5-15")
	if err != nil {
		t.Fatal(err)
	}
	shaped := shapeLadderProfiles(profiles, options, nil)
	found := false
	for _, p := range shaped {
		if p.ChainFlag() != "--psiphon" {
			t.Fatalf("strict chain escaped to another exit: %v", p.Args)
		}
		if p.Transport() == "masque-h2" {
			found = true
			if p.Value("--masque-sni") != "cloudflare.com" || !p.Has("--tls-ciphers") || !p.Has("--fragment") {
				t.Fatalf("chain TLS settings ignored: %v", p.Args)
			}
		}
	}
	if !found {
		t.Fatal("missing H2 chain")
	}
}

func TestChainPlanKeepsIndependentRoutesAndFullHelperBudget(t *testing.T) {
	profiles, err := ladderProfilesForLaunch("psiphon", "psiphon-warp", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	attempts := planLadderAttempts(profiles, "127.0.0.1:1080")
	if len(attempts) < 4 {
		t.Fatalf("expected independent chain routes, got %v", attempts)
	}
	seen := make(map[string]bool)
	var firstPass time.Duration
	for _, attempt := range attempts[:4] {
		p := attempt.profile
		key := p.Transport()
		if attempt.carrier != "" {
			if key != "masque-h2" {
				t.Fatalf("UDP forced through TCP carrier: %v", p.Args)
			}
			key += "/fast"
		}
		seen[key] = true
		if p.Value("--scan") != "turbo" {
			t.Fatalf("first pass not bounded by quick scan: %v", p.Args)
		}
		budget := ladderAttemptBudget(p)
		if budget < 180*time.Second+45*time.Second {
			t.Fatalf("inner Psiphon budget lost: %v", budget)
		}
		firstPass += budget
	}
	for _, key := range []string{"masque-h2", "masque-h2/fast", "wireguard", "masque-h3"} {
		if !seen[key] {
			t.Fatalf("first pass missing %s: %v", key, seen)
		}
	}
	if budget := nativeStartupBudget("psiphon", &nativeOptions{method: "psiphon-warp", stateDir: t.TempDir()}); budget <= firstPass {
		t.Fatalf("session deadline %v starves first pass %v", budget, firstPass)
	}
}

func TestRememberedStandaloneRetainsChainPreferenceAndCarrier(t *testing.T) {
	dir := t.TempDir()
	chain := aether.Profile{Label: "chain", Args: []string{"--masque", "--h2", "--psiphon"}}
	direct := aether.Profile{Label: "direct", Args: []string{"--psiphon-only"}}
	attempts := []ladderAttempt{{profile: chain}, {profile: direct}, {profile: direct, carrier: "127.0.0.1:1234"}}
	if err := saveNativeTLSHistory(dir, "standalone", memoryProfile(direct, true, false)); err != nil {
		t.Fatal(err)
	}
	got := preferRememberedStandalone(attempts, dir, "standalone")
	if got[0].profile.Label != chain.Label || got[1].carrier == "" || got[2].carrier != "" {
		t.Fatalf("standalone history changed chain priority or lost carrier: %+v", got)
	}
	if attempts[1].carrier != "" {
		t.Fatal("original inventory mutated")
	}
	if got := preferRememberedStandalone(attempts, dir, "other-network"); got[1].carrier != "" {
		t.Fatal("history crossed network scope")
	}
}
