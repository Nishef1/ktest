package main

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/autoconnect"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

var (
	desktopAutoMu       sync.Mutex
	desktopAutoProfiles = autoconnect.NewClassifierCache(autoconnect.DefaultClassifierCacheTTL)
	desktopAutoActive   autoconnect.CandidateRecipe
)

func desktopAutoStore() *autoconnect.Store {
	return autoconnect.NewStore(filepath.Join(warpDir(), "autoconnect-cache.json"))
}

func newDesktopAutoConnect(u *term, foreignExit bool) *autoconnect.Engine {
	return &autoconnect.Engine{
		Store:    desktopAutoStore(),
		Profiles: desktopAutoProfiles,
		Ladder:   smartproxy.DefaultEscalationLadder,
		PlanOptions: autoconnect.PlanOptions{
			ForeignExit: foreignExit,
		},
		Classifier: func(ctx context.Context) pathdiag.FirewallProfile {
			return pathdiag.ClassifyFirewall(ctx, pathdiag.DefaultFirewallProber{})
		},
		Dialer: func(ctx context.Context, r autoconnect.CandidateRecipe) error {
			return ctx.Err()
		},
		UploadProbe: func(_ context.Context, _ autoconnect.CandidateRecipe) egresscheck.UploadProbeResult {
			return egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, Detail: "preflight"}
		},
		OnEvent: func(ev autoconnect.Event) {
			if u != nil && ev.Message != "" {
				u.Line(toneInfo, "Auto-connect: %s", ev.Message)
			}
		},
	}
}

// runDesktopAutoPreflight classifies the active firewall (cached 15m), checks
// the persistent per-network winner cache, and updates the active desktop
// auto-connect recipe without blocking on heavy full uploads. When o.reprobe
// is set it rotates away from the previously active recipe.
func runDesktopAutoPreflight(ctx context.Context, u *term, o connectOptions) (autoconnect.Result, string, error) {
	if o.reprobe {
		res, err := switchDesktopAutoRoute(ctx, u, o.mode.exitOnly())
		return res, networkSignature(ctx), err
	}
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	sig := networkSignature(pctx)
	engine := newDesktopAutoConnect(u, o.mode.exitOnly())
	res, err := engine.Connect(pctx, sig, false)
	if err != nil {
		return res, sig, err
	}
	desktopAutoMu.Lock()
	desktopAutoActive = res.Recipe
	desktopAutoMu.Unlock()
	if u != nil {
		source := "fresh"
		if res.FromCache {
			source = "cached"
		}
		u.Line(toneOK, "Auto-connect plan: %s (%s, firewall: %s)", res.Recipe.Label, source, res.Profile.Label)
	}
	return res, sig, nil
}

// switchDesktopAutoRoute penalizes the active recipe and rotates to the next
// healthy candidate on demand (manual "Switch / Re-probe Route").
func switchDesktopAutoRoute(ctx context.Context, u *term, foreignExit bool) (autoconnect.Result, error) {
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	sig := networkSignature(pctx)
	desktopAutoMu.Lock()
	cur := desktopAutoActive
	desktopAutoMu.Unlock()
	engine := newDesktopAutoConnect(u, foreignExit)
	res, err := engine.Rotate(pctx, sig, cur)
	if err != nil {
		return res, err
	}
	desktopAutoMu.Lock()
	desktopAutoActive = res.Recipe
	desktopAutoMu.Unlock()
	return res, nil
}
