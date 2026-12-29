package autoconnect

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestBuildCandidatePlanRankings(t *testing.T) {
	opts := PlanOptions{HasRuntimeFlags: true, ZeroCopyAvailable: true, OOB0Available: true}

	t.Run("MCI IPv4 whitelist never uses www.cloudflare.com on IPv4 masque-h2", func(t *testing.T) {
		plan := BuildCandidatePlan(pathdiag.FirewallProfile{IPv4WhitelistActive: true}, opts)
		if len(plan) < 4 {
			t.Fatalf("plan too short: %d", len(plan))
		}
		if plan[0].Method != "masque-h3" || !plan[0].STUNOpener {
			t.Fatalf("expected masque-h3 with STUN opener first, got %+v", plan[0])
		}
		for _, r := range plan {
			if !r.IPv6 && r.Method == "masque-h2" && strings.EqualFold(r.SNI, "www.cloudflare.com") {
				t.Fatalf("blocked www.cloudflare.com leaked into IPv4 masque-h2 candidate: %+v", r)
			}
		}
	})

	t.Run("MCI IPv4 whitelist with UDP drop promotes TCP masque-h2", func(t *testing.T) {
		plan := BuildCandidatePlan(pathdiag.FirewallProfile{IPv4WhitelistActive: true, UDP15PacketDrop: true}, opts)
		if plan[0].Method != "masque-h2" {
			t.Fatalf("expected masque-h2 promoted above UDP on UDP drop, got %+v", plan[0])
		}
	})

	t.Run("IPv6 available promotes IPv6 and oob.0", func(t *testing.T) {
		plan := BuildCandidatePlan(pathdiag.FirewallProfile{IPv6Available: true}, opts)
		if !plan[0].IPv6 || plan[0].Method != "masque-h2" {
			t.Fatalf("expected IPv6 masque-h2 first, got %+v", plan[0])
		}
		if !plan[1].IPv6 || plan[1].Method != "wireguard" {
			t.Fatalf("expected IPv6 wireguard second, got %+v", plan[1])
		}
		if plan[2].Method != "oob.0" {
			t.Fatalf("expected oob.0 third, got %+v", plan[2])
		}
	})

	t.Run("Irancell upload throttle promotes firefox before chrome", func(t *testing.T) {
		plan := BuildCandidatePlan(pathdiag.FirewallProfile{UploadPacketThrottle: true}, opts)
		if plan[0].Method != "masque-h2" || plan[0].Fingerprint != "firefox" {
			t.Fatalf("expected firefox masque-h2 first on throttle, got %+v", plan[0])
		}
		foundFF := false
		for _, r := range plan {
			if r.Method == "ff" {
				foundFF = true
			}
		}
		if !foundFF {
			t.Fatal("expected F&F candidate in Irancell throttle plan")
		}
	})
}

func TestEngineStallFailoverCachedWinnerAndPenaltyFeedback(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "autoconnect.json"))
	ladder := smartproxy.NewEscalationLadder()
	var events []Stage
	stalledID := "aether:masque-h3:stun"

	eng := &Engine{
		Store:       store,
		Profiles:    NewClassifierCache(DefaultClassifierCacheTTL),
		Ladder:      ladder,
		PlanOptions: PlanOptions{HasRuntimeFlags: true, ZeroCopyAvailable: true, OOB0Available: true},
		Classifier: func(context.Context) pathdiag.FirewallProfile {
			return pathdiag.FirewallProfile{Label: "MCI-Whitelist-IPv4", IPv4WhitelistActive: true}
		},
		Dialer: func(context.Context, CandidateRecipe) error { return nil },
		UploadProbe: func(_ context.Context, r CandidateRecipe) egresscheck.UploadProbeResult {
			if r.ID == stalledID {
				return egresscheck.UploadProbeResult{Status: egresscheck.UploadStalled, Detail: "stalled at 12 packets"}
			}
			return egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, Detail: "ok"}
		},
		OnEvent: func(ev Event) { events = append(events, ev.Stage) },
	}

	res, err := eng.Connect(context.Background(), "net-mci", false)
	if err != nil {
		t.Fatalf("Connect error: %v", err)
	}
	if res.FromCache {
		t.Fatal("first connect must not be from cache")
	}
	if res.Recipe.ID == stalledID {
		t.Fatalf("stalled candidate should have been rejected: %+v", res.Recipe)
	}
	if res.Recipe.Method != "masque-h2" {
		t.Fatalf("expected failover to masque-h2, got %+v", res.Recipe)
	}
	if store.Penalties("net-mci")[stalledID] != 100 {
		t.Fatalf("expected +100 stall penalty in store, got %v", store.Penalties("net-mci"))
	}
	if len(events) == 0 || events[len(events)-1] != StageConnected {
		t.Fatalf("expected StageConnected event at end, got %v", events)
	}

	// Second connect on same network must take cached winner fast path in 1 attempt.
	classifyCalled := false
	eng.Classifier = func(context.Context) pathdiag.FirewallProfile {
		classifyCalled = true
		return pathdiag.FirewallProfile{}
	}
	res2, err := eng.Connect(context.Background(), "net-mci", false)
	if err != nil {
		t.Fatalf("second Connect error: %v", err)
	}
	if !res2.FromCache || res2.Attempts != 1 || classifyCalled {
		t.Fatalf("expected cached fast-path without re-classify: res=%+v classifyCalled=%v", res2, classifyCalled)
	}

	// Simulate mid-session stall triggering Watchdog rotation.
	wd := NewWatchdog(res2.Recipe)
	if _, rotated, _ := wd.HealIfNeeded(context.Background(), eng, "net-mci", true); rotated {
		t.Fatal("first stall should not exceed threshold 2")
	}
	res3, rotated, err := wd.HealIfNeeded(context.Background(), eng, "net-mci", true)
	if err != nil || !rotated {
		t.Fatalf("second stall should rotate: rotated=%v err=%v", rotated, err)
	}
	if res3.Recipe.ID == res2.Recipe.ID {
		t.Fatalf("expected rotation away from %s, got same recipe", res2.Recipe.ID)
	}
	if wd.Active().ID != res3.Recipe.ID {
		t.Fatalf("watchdog active recipe not updated: got %s want %s", wd.Active().ID, res3.Recipe.ID)
	}
}
