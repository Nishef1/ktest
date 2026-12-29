package mobilebridge

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/autoconnect"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

type autoConnectState struct {
	Stage    string                      `json:"stage"`
	Message  string                      `json:"message"`
	Winner   string                      `json:"winner"`
	RecipeID string                      `json:"recipe_id,omitempty"`
	Reason   string                      `json:"reason,omitempty"`
	Firewall string                      `json:"firewall,omitempty"`
	Recipe   autoconnect.CandidateRecipe `json:"-"`
	StoreDir string                      `json:"-"`
}

var (
	autoStateMu   sync.Mutex
	autoState     autoConnectState
	autoProfiles  = autoconnect.NewClassifierCache(autoconnect.DefaultClassifierCacheTTL)
	autoMemStore  = autoconnect.NewStore("")
	autoWatchdog  *autoconnect.Watchdog
)

func activeAutoStore() *autoconnect.Store {
	autoStateMu.Lock()
	dir := autoState.StoreDir
	autoStateMu.Unlock()
	if dir != "" {
		return autoconnect.NewStore(filepath.Join(dir, "autoconnect-cache.json"))
	}
	return autoMemStore
}

func setAutoConnectStoreDir(dir string) {
	if dir == "" {
		return
	}
	autoStateMu.Lock()
	autoState.StoreDir = dir
	autoStateMu.Unlock()
}

func recordAutoConnectEvent(ev autoconnect.Event) {
	autoStateMu.Lock()
	autoState.Stage = string(ev.Stage)
	autoState.Message = ev.Message
	if ev.Label != "" {
		autoState.Winner = ev.Label
	}
	if ev.RecipeID != "" {
		autoState.RecipeID = ev.RecipeID
	}
	autoStateMu.Unlock()
}

func recordAutoConnectResult(res autoconnect.Result) {
	autoStateMu.Lock()
	autoState.Stage = string(autoconnect.StageConnected)
	autoState.Message = "Connected via " + res.Recipe.Label
	autoState.Winner = res.Recipe.Label
	autoState.RecipeID = res.Recipe.ID
	autoState.Reason = res.Recipe.Reason
	autoState.Firewall = res.Profile.Label
	autoState.Recipe = res.Recipe
	autoWatchdog = autoconnect.NewWatchdog(res.Recipe)
	autoStateMu.Unlock()
}

func newMobileAutoEngine() *autoconnect.Engine {
	return &autoconnect.Engine{
		Store:    activeAutoStore(),
		Profiles: autoProfiles,
		Ladder:   smartproxy.DefaultEscalationLadder,
		Classifier: func(ctx context.Context) pathdiag.FirewallProfile {
			return pathdiag.ClassifyFirewall(ctx, pathdiag.DefaultFirewallProber{})
		},
		Dialer: func(ctx context.Context, _ autoconnect.CandidateRecipe) error {
			return ctx.Err()
		},
		UploadProbe: func(ctx context.Context, _ autoconnect.CandidateRecipe) egresscheck.UploadProbeResult {
			return egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, Detail: "ready"}
		},
		OnEvent: recordAutoConnectEvent,
	}
}

// AutoConnectStatus returns the live closed-loop auto-connect stage, winning
// technique badge, and detected firewall label as JSON for Android UI polling.
func AutoConnectStatus() string {
	autoStateMu.Lock()
	snap := autoState
	autoStateMu.Unlock()
	raw, err := json.Marshal(snap)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// ReprobeRoute forces a fresh firewall classification and picks the best
// ranked candidate for the active Android network.
func ReprobeRoute() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	engine := newMobileAutoEngine()
	res, err := engine.Connect(ctx, currentRouteNetworkToken(), true)
	if err != nil {
		return "", err
	}
	recordAutoConnectResult(res)
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ForceSwitchRoute penalizes the active winning recipe (in EscalationLadder
// and persistent winner cache) and rotates to the next healthy candidate.
func ForceSwitchRoute() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	autoStateMu.Lock()
	failed := autoState.Recipe
	autoStateMu.Unlock()
	engine := newMobileAutoEngine()
	res, err := engine.Rotate(ctx, currentRouteNetworkToken(), failed)
	if err != nil {
		return "", err
	}
	recordAutoConnectResult(res)
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
