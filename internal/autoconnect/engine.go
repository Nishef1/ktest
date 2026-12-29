package autoconnect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

// Stage identifies the current phase of the closed-loop Auto-Connect engine.
type Stage string

const (
	StageClassifying     Stage = "classifying"
	StageTryingCached    Stage = "trying_cached"
	StageTesting         Stage = "testing"
	StageVerifyingUpload Stage = "verifying_upload"
	StageStalled         Stage = "stalled"
	StageRotating        Stage = "rotating"
	StageConnected       Stage = "connected"
	StageFailed          Stage = "failed"
)

// Event is a concise, user-friendly progress update emitted by Engine.
type Event struct {
	Stage    Stage     `json:"stage"`
	Message  string    `json:"message"`
	RecipeID string    `json:"recipe_id,omitempty"`
	Label    string    `json:"label,omitempty"`
	Err      string    `json:"err,omitempty"`
	At       time.Time `json:"at"`
}

// Result describes the verified winning connection recipe.
type Result struct {
	Recipe    CandidateRecipe               `json:"recipe"`
	Profile   pathdiag.FirewallProfile      `json:"profile"`
	Upload    egresscheck.UploadProbeResult `json:"upload"`
	FromCache bool                          `json:"from_cache"`
	Attempts  int                           `json:"attempts"`
}

// Engine orchestrates firewall classification, cached-winner fast reconnect,
// anti-stall upload verification, escalation penalty feedback, and rotation.
type Engine struct {
	Store       *Store
	Profiles    *ClassifierCache
	Ladder      *smartproxy.EscalationLadder
	PlanOptions PlanOptions
	Classifier  func(ctx context.Context) pathdiag.FirewallProfile
	Dialer      func(ctx context.Context, recipe CandidateRecipe) error
	UploadProbe func(ctx context.Context, recipe CandidateRecipe) egresscheck.UploadProbeResult
	OnEvent     func(Event)
}

func (e *Engine) emit(stage Stage, msg string, recipe CandidateRecipe, err error) {
	if e.OnEvent == nil {
		return
	}
	ev := Event{
		Stage:    stage,
		Message:  msg,
		RecipeID: recipe.ID,
		Label:    recipe.Label,
		At:       time.Now(),
	}
	if err != nil {
		ev.Err = err.Error()
	}
	e.OnEvent(ev)
}

func (e *Engine) defaults() (*smartproxy.EscalationLadder, func(context.Context) pathdiag.FirewallProfile, func(context.Context, CandidateRecipe) egresscheck.UploadProbeResult) {
	ladder := e.Ladder
	if ladder == nil {
		ladder = smartproxy.DefaultEscalationLadder
	}
	classifier := e.Classifier
	if classifier == nil {
		classifier = func(ctx context.Context) pathdiag.FirewallProfile {
			return pathdiag.ClassifyFirewall(ctx, pathdiag.DefaultFirewallProber{})
		}
	}
	uploadProbe := e.UploadProbe
	if uploadProbe == nil {
		uploadProbe = func(ctx context.Context, _ CandidateRecipe) egresscheck.UploadProbeResult {
			return egresscheck.ProbeUpload(ctx, egresscheck.UploadProbeConfig{
				TotalBytes:   512 << 10,
				StallTimeout: 3 * time.Second,
				TotalTimeout: 8 * time.Second,
			})
		}
	}
	return ladder, classifier, uploadProbe
}

// Connect runs the closed-loop auto-connect workflow:
//  1. On the same network (unless forceReprobe), try cached winner FIRST.
//  2. Classify the active firewall (cached 15m, refreshed on failure/force).
//  3. Try ranked candidates, requiring a healthy sustained upload probe.
//  4. Penalize stalled/failed recipes in EscalationLadder + persistent Store.
//  5. Persist and return the winning recipe.
func (e *Engine) Connect(ctx context.Context, networkKey string, forceReprobe bool) (Result, error) {
	return e.connectExcluding(ctx, networkKey, forceReprobe, "")
}

// Rotate forces failover away from excludeID (penalizing it first) and
// selects the next healthy candidate.
func (e *Engine) Rotate(ctx context.Context, networkKey string, failed CandidateRecipe) (Result, error) {
	e.emit(StageRotating, "Rotating away from "+failed.Label+"…", failed, nil)
	ladder, _, _ := e.defaults()
	if failed.ID != "" {
		if failed.EscalationKey != "" && failed.EscalationKey != smartproxy.StrategyAetherTunnel {
			ladder.RecordUploadProbe(failed.EscalationKey, smartproxy.UploadOutcomeStalled)
		}
		_ = e.Store.RecordPenalty(networkKey, failed.ID, 100)
	}
	return e.connectExcluding(ctx, networkKey, true, failed.ID)
}

func (e *Engine) connectExcluding(ctx context.Context, networkKey string, forceReprobe bool, excludeID string) (Result, error) {
	if e.Dialer == nil {
		return Result{}, errors.New("autoconnect: nil Dialer")
	}
	ladder, classifier, uploadProbe := e.defaults()
	attempts := 0

	// 1. Fast reconnect via per-network cached winner.
	if !forceReprobe && e.Store != nil {
		if cached, ok := e.Store.GetWinner(networkKey); ok && cached.Recipe.ID != excludeID {
			e.emit(StageTryingCached, "Trying cached winner: "+cached.Recipe.Label+"…", cached.Recipe, nil)
			attempts++
			if up, err := e.tryCandidate(ctx, cached.Recipe, uploadProbe); err == nil {
				e.recordHealthy(networkKey, cached.Recipe, cached.Profile, ladder)
				e.emit(StageConnected, "Connected via "+cached.Recipe.Label, cached.Recipe, nil)
				return Result{
					Recipe:    cached.Recipe,
					Profile:   cached.Profile,
					Upload:    up,
					FromCache: true,
					Attempts:  attempts,
				}, nil
			} else {
				e.recordFailure(networkKey, cached.Recipe, up, err, ladder)
			}
		}
	}

	// 2. Classify firewall (cached 15m unless forceReprobe).
	var profile pathdiag.FirewallProfile
	var hasProfile bool
	if !forceReprobe && e.Profiles != nil {
		profile, hasProfile = e.Profiles.Get(networkKey)
	}
	if !hasProfile {
		e.emit(StageClassifying, "Classifying firewall…", CandidateRecipe{}, nil)
		profile = classifier(ctx)
		if e.Profiles != nil {
			e.Profiles.Set(networkKey, profile)
		}
	}

	// 3. Build ranked plan and apply live + persisted penalty feedback.
	plan := BuildCandidatePlan(profile, e.PlanOptions)
	penalties := e.Store.Penalties(networkKey)
	plan = reorderByPenalties(plan, ladder, penalties)

	// 4. Probe candidates until one connects AND passes sustained upload probe.
	var lastErr error
	for _, recipe := range plan {
		if recipe.ID == excludeID {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		attempts++
		e.emit(StageTesting, "Testing "+recipe.Label+"…", recipe, nil)
		up, err := e.tryCandidate(ctx, recipe, uploadProbe)
		if err == nil {
			e.recordHealthy(networkKey, recipe, profile, ladder)
			e.emit(StageConnected, "Connected via "+recipe.Label, recipe, nil)
			return Result{
				Recipe:    recipe,
				Profile:   profile,
				Upload:    up,
				FromCache: false,
				Attempts:  attempts,
			}, nil
		}
		lastErr = err
		e.recordFailure(networkKey, recipe, up, err, ladder)
	}

	if lastErr == nil {
		lastErr = ErrNoHealthyCandidate
	}
	finalErr := fmt.Errorf("%w: %v", ErrNoHealthyCandidate, lastErr)
	e.emit(StageFailed, finalErr.Error(), CandidateRecipe{}, finalErr)
	return Result{}, finalErr
}

func (e *Engine) tryCandidate(
	ctx context.Context,
	recipe CandidateRecipe,
	uploadProbe func(context.Context, CandidateRecipe) egresscheck.UploadProbeResult,
) (egresscheck.UploadProbeResult, error) {
	if err := e.Dialer(ctx, recipe); err != nil {
		return egresscheck.UploadProbeResult{
			Status: egresscheck.UploadFailed,
			Detail: err.Error(),
		}, err
	}
	e.emit(StageVerifyingUpload, "Verifying upload stability…", recipe, nil)
	up := uploadProbe(ctx, recipe)
	if up.Status != egresscheck.UploadHealthy {
		detail := up.Detail
		if detail == "" {
			detail = string(up.Status)
		}
		return up, fmt.Errorf("upload check %s: %s", up.Status, detail)
	}
	return up, nil
}

func (e *Engine) recordHealthy(networkKey string, recipe CandidateRecipe, profile pathdiag.FirewallProfile, ladder *smartproxy.EscalationLadder) {
	if recipe.EscalationKey != "" {
		ladder.RecordUploadProbe(recipe.EscalationKey, smartproxy.UploadOutcomeHealthy)
	}
	_ = e.Store.RecordWinner(networkKey, recipe, profile)
}

func (e *Engine) recordFailure(networkKey string, recipe CandidateRecipe, up egresscheck.UploadProbeResult, err error, ladder *smartproxy.EscalationLadder) {
	// Only update the shared EscalationLadder for distinct client-side
	// strategies; individual tunnel recipes (e.g. masque-h3 vs masque-h2) are
	// penalized per-recipe in Store so stalling one does not poison the rest.
	updateLadder := recipe.EscalationKey != "" && recipe.EscalationKey != smartproxy.StrategyAetherTunnel
	if up.Status == egresscheck.UploadStalled {
		if updateLadder {
			ladder.RecordUploadProbe(recipe.EscalationKey, smartproxy.UploadOutcomeStalled)
		}
		_ = e.Store.RecordPenalty(networkKey, recipe.ID, 100)
		e.emit(StageStalled, "Upload stalled on "+recipe.Label+"; rotating…", recipe, err)
		return
	}
	if updateLadder {
		ladder.RecordUploadProbe(recipe.EscalationKey, smartproxy.UploadOutcomeFailed)
	}
	_ = e.Store.RecordPenalty(networkKey, recipe.ID, 25)
}
