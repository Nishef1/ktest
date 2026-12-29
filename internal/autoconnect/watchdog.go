package autoconnect

import (
	"context"
	"sync"
)

// Watchdog monitors a live session's transfer health without spamming probes
// when idle. It triggers rotation only after consecutive stalls or failures
// cross its thresholds.
type Watchdog struct {
	mu                  sync.Mutex
	StallThreshold      int
	FailureThreshold    int
	consecutiveStalls   int
	consecutiveFailures int
	active              CandidateRecipe
}

// NewWatchdog returns a watchdog with conservative defaults (2 consecutive
// stalls or 3 consecutive failures before healing).
func NewWatchdog(active CandidateRecipe) *Watchdog {
	return &Watchdog{
		StallThreshold:   2,
		FailureThreshold: 3,
		active:           active,
	}
}

// Active returns the currently tracked live recipe.
func (w *Watchdog) Active() CandidateRecipe {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.active
}

// SetActive updates the active recipe after a manual switch or rotation.
func (w *Watchdog) SetActive(r CandidateRecipe) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.active = r
	w.consecutiveStalls = 0
	w.consecutiveFailures = 0
}

// RecordSuccess clears accumulated degradation streaks.
func (w *Watchdog) RecordSuccess() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.consecutiveStalls = 0
	w.consecutiveFailures = 0
}

// RecordFailure records a live transfer failure (stalled=true for packet-count
// upload stalls) and reports whether self-healing rotation should trigger.
func (w *Watchdog) RecordFailure(stalled bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.consecutiveFailures++
	if stalled {
		w.consecutiveStalls++
	}
	stallLimit := w.StallThreshold
	if stallLimit <= 0 {
		stallLimit = 2
	}
	failLimit := w.FailureThreshold
	if failLimit <= 0 {
		failLimit = 3
	}
	return w.consecutiveStalls >= stallLimit || w.consecutiveFailures >= failLimit
}

// HealIfNeeded checks the current failure streak and rotates via engine when
// the active route has degraded.
func (w *Watchdog) HealIfNeeded(ctx context.Context, engine *Engine, networkKey string, stalled bool) (Result, bool, error) {
	if !w.RecordFailure(stalled) {
		return Result{}, false, nil
	}
	failed := w.Active()
	res, err := engine.Rotate(ctx, networkKey, failed)
	if err != nil {
		return Result{}, true, err
	}
	w.SetActive(res.Recipe)
	return res, true, nil
}
