package mobilebridge

import (
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestSharedOuterWinnerRanksChainWithoutChangingExit(t *testing.T) {
	dir := t.TempDir()
	plain := aether.Profile{Label: "H3", Args: []string{"--masque", "--h3", "--scan", "turbo"}}
	chain := aether.Profile{Label: "H3 chain", Args: []string{"--masque", "--h3", "--psiphon"}}
	h2 := aether.Profile{Label: "H2 chain", Args: []string{"--masque", "--h2", "--psiphon"}}
	if err := saveNativeTLSHistory(dir, "outer", memoryProfile(plain, false, true)); err != nil {
		t.Fatal(err)
	}
	attempts := []ladderAttempt{{profile: h2}, {profile: chain}}
	got := preferRememberedChain(attempts, dir, "outer", "chain")
	if got[0].profile.Label != chain.Label || got[0].profile.ChainFlag() != "--psiphon" {
		t.Fatalf("outer winner not reused within requested exit: %v", got)
	}
	if err := saveNativeTLSHistory(dir, "chain", memoryProfile(h2, false, false)); err != nil {
		t.Fatal(err)
	}
	if got := preferRememberedChain(attempts, dir, "outer", "chain"); got[0].profile.Label != h2.Label {
		t.Fatal("fully verified chain should outrank outer-only evidence")
	}
	if got := preferRememberedChain(attempts, dir, "other-network", "other-chain"); got[0].profile.Label != h2.Label {
		t.Fatal("reused history across networks")
	}
}

func TestIPv4OnlyCarrierDoesNotRemoveIPv4OrUnknownIPv6(t *testing.T) {
	v4 := aether.Profile{Args: []string{"--masque", "--h2"}}
	v6 := aether.Profile{Args: []string{"--masque", "--h2", "-6"}}
	profiles := []aether.Profile{v6, v4}
	if got := eligibleOuterProfiles(profiles, 1); len(got) != 1 || got[0].Has("-6") {
		t.Fatalf("IPv4-only carrier attempted IPv6: %v", got)
	}
	for _, state := range []int32{0, 2} {
		if got := eligibleOuterProfiles(profiles, state); len(got) != 2 {
			t.Fatalf("state %d unnecessarily removed IPv6", state)
		}
	}
}

func TestSharedOuterFastProfileNormalizesCarrierWithoutMixingDirect(t *testing.T) {
	plain := aether.Profile{Args: []string{"--masque", "--h2", "--no-fragment", "--upstream", aether.LocalCarrierURL}}
	chain := aether.Profile{Args: []string{"--masque", "--h2", "--psiphon"}}
	if memoryProfile(plain, false, true).ID() != memoryProfile(chain, true, true).ID() {
		t.Fatal("same outer Fast route was not shared")
	}
	if memoryProfile(plain, false, true).ID() == memoryProfile(chain, false, true).ID() {
		t.Fatal("Fast and direct evidence must remain distinct")
	}
}

func TestMeasuredNativeWinnerSurvivesOrdinarySuccessAndMatchesQuickScan(t *testing.T) {
	dir := t.TempDir()
	measured := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--no-fragment"}}
	other := aether.Profile{Label: "H3", Args: []string{"--masque", "--h3"}}
	quick := aether.QuickScanProfile(measured)
	if err := saveNativeTLSHistory(dir, "network|measured-v1", measuredNativeProfile(measured)); err != nil {
		t.Fatal(err)
	}
	if err := saveNativeTLSHistory(dir, "network", other); err != nil {
		t.Fatal(err)
	}
	got := preferMeasuredNative([]aether.Profile{other, quick, measured}, dir, "network")
	if got[0].ID() != other.ID() {
		t.Fatalf("old measurement overrode newer connection evidence: %+v", got)
	}
	if _, ok := freshNativeHint(dir, "network|measured-v1"); !ok {
		t.Fatal("ordinary success erased measured evidence")
	}
	if err := saveNativeTLSHistory(dir, "network|measured-v1", measuredNativeProfile(measured)); err != nil {
		t.Fatal(err)
	}
	got = preferMeasuredNative([]aether.Profile{other, quick, measured}, dir, "network")
	if got[0].ID() != quick.ID() {
		t.Fatalf("new measured winner did not match quick profile: %+v", got)
	}
	got = preferMeasuredNative([]aether.Profile{other, quick}, dir, "other-network")
	if got[0].ID() != other.ID() {
		t.Fatal("measured history crossed networks")
	}
	different := aether.Profile{Label: measured.Label, Args: []string{"--masque", "--h2"}}
	got = preferMeasuredNative([]aether.Profile{other, different}, dir, "network")
	if got[0].ID() != other.ID() {
		t.Fatal("measured history matched different TLS options")
	}
}

func TestRememberedNativeRouteMustExistInEligibleInventory(t *testing.T) {
	dir := t.TempDir()
	plain := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	ech := aether.Profile{Label: "H2 ECH", Args: []string{"--masque", "--h2", "--ech", "old-config"}}
	if err := saveNativeTLSHistory(dir, "outer", memoryProfile(ech, false, true)); err != nil {
		t.Fatal(err)
	}
	hint, ok := freshNativeHint(dir, "outer")
	if !ok || hasRememberedNativeRoute([]aether.Profile{plain}, hint, ok, nativeHint{}, false) {
		t.Fatal("absent ECH profile treated as a warm connection")
	}
	ech.Args[3] = "fresh-config"
	if !hasRememberedNativeRoute([]aether.Profile{plain, ech}, hint, ok, nativeHint{}, false) {
		t.Fatal("refreshed eligible ECH profile lost its stable identity")
	}
}
