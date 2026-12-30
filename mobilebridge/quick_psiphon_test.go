package mobilebridge

import (
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestAutomaticPsiphonTriesThePlainRouteBrieflyFirst(t *testing.T) {
	profiles, err := ladderProfilesForLaunch("psiphon", "auto", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	planned := planLadderAttempts(profiles, "127.0.0.1:1080")
	got := withQuickPsiphon(planned)
	if len(got) != len(planned)+1 || !got[0].quick || got[0].profile.Has("--psiphon-mode") || got[0].carrier != "" {
		t.Fatalf("first attempt: %+v", got[0])
	}
	if got[0].budget() != quickPsiphonBudget || got[1].quick || got[1].budget() != ladderAttemptBudget(got[1].profile) {
		t.Fatal("only the first attempt is brief")
	}
	chain := ladderAttempt{profile: aether.Profile{Args: []string{"--masque", "--h2", "--psiphon"}}}
	mixed := withQuickPsiphon(append([]ladderAttempt{chain}, planned...))
	if mixed[0].profile.ChainFlag() == "" || !mixed[1].quick {
		t.Fatal("an explicit WARP-first order was not kept")
	}
}
