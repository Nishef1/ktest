package mobilebridge

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/autoconnect"
)

const parallelRaceWorkers = 3
const parallelRaceStagger = 150 * time.Millisecond

func raceKey(p aether.Profile) string {
	key := p.Method()
	if p.Has("-6") {
		key += "/ipv6"
	}
	if p.ExitNode() != "" {
		key += "/" + p.ExitNode()
	} else if p.LocalCarrier() {
		key += "/local-carrier"
	}
	return key
}

// pickRaceWave selects up to max distinct transport paths from attempts so the
// first parallel wave races genuinely different protocols (e.g. masque-h3
// udp-stun, masque-h3 direct, masque-h2) instead of duplicates.
func pickRaceWave(attempts []aether.Profile, max int) (wave, rest []aether.Profile) {
	if max <= 0 || len(attempts) == 0 {
		return nil, attempts
	}
	seen := make(map[string]bool, max)
	for _, p := range attempts {
		key := raceKey(p)
		if len(wave) < max && !seen[key] {
			seen[key] = true
			wave = append(wave, p)
			continue
		}
		rest = append(rest, p)
	}
	return wave, rest
}

// canParallelRace allows parallel racing only in Auto mode when the first
// candidate's identity is already enrolled on disk (cold enrollment stays
// strictly sequential to avoid duplicate registrations).
func canParallelRace(o nativeOptions, attempts []aether.Profile) bool {
	if (o.method != "" && o.method != "auto") || o.profile != nil || len(attempts) < 2 {
		return false
	}
	for _, p := range attempts[:min(parallelRaceWorkers, len(attempts))] {
		if len(aether.IdentityRequirements(p)) > 0 && !aether.ReadyIdentity(p, o.stateDir) {
			return false
		}
	}
	return true
}

type raceOutcome struct {
	core    *nativeCore
	checked observedExit
	profile aether.Profile
	err     error
}

// raceNativeProfiles starts up to len(wave) diverse candidates concurrently,
// returns the first candidate that passes real HTTPS verification, and cancels
// plus stops every losing core before returning.
func raceNativeProfiles(
	ctx context.Context,
	o nativeOptions,
	wave []aether.Profile,
	stagger time.Duration,
	launchFn func(context.Context, string, nativeOptions) (*nativeCore, error),
	waitFn func(context.Context, string, *nativeCore) (observedExit, error),
) (*nativeCore, observedExit, aether.Profile, error) {
	if len(wave) == 0 {
		return nil, observedExit{}, aether.Profile{}, fmt.Errorf("empty race wave")
	}
	labels := make([]string, len(wave))
	for i, p := range wave {
		labels[i] = p.Label
	}
	detail := fmt.Sprintf("Racing %d paths: %s", len(wave), strings.Join(labels, " · "))
	setNativeStartupDetail("aether", detail)
	recordAutoConnectEvent(autoconnect.Event{
		Stage:   autoconnect.StageTesting,
		Message: detail,
		At:      time.Now(),
	})

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	outcomes := make(chan raceOutcome, len(wave))
	var wg sync.WaitGroup
	for idx, orig := range wave {
		p := aether.WithoutQuickReconnect(orig)
		origProfile := orig
		wg.Add(1)
		go func(i int, profile, original aether.Profile) {
			defer wg.Done()
			if i > 0 && stagger > 0 {
				t := time.NewTimer(time.Duration(i) * stagger)
				select {
				case <-raceCtx.Done():
					t.Stop()
					outcomes <- raceOutcome{profile: original, err: raceCtx.Err()}
					return
				case <-t.C:
				}
			}
			if err := raceCtx.Err(); err != nil {
				outcomes <- raceOutcome{profile: original, err: err}
				return
			}
			candidate := o
			candidate.profile = &profile
			candidate.identityChecks = nil
			candidate.skipGatewayMemory = true
			if profile.ExitNode() != "" {
				candidate.carrier = ""
			}
			core, err := launchFn(raceCtx, "aether", candidate)
			if err != nil {
				outcomes <- raceOutcome{profile: original, err: fmt.Errorf("%s: %w", original.Label, err)}
				return
			}
			attempt, cancelAttempt := context.WithTimeout(raceCtx, aether.AttemptTimeout(profile)+15*time.Second)
			checked, err := waitFn(attempt, "aether", core)
			cancelAttempt()
			if err != nil {
				core.stop()
				if forced := original.Value("--exit-loc"); forced != "" {
					err = fmt.Errorf("%s (forced exit country %s can reject working WARP exits): %w", original.Label, forced, err)
				} else {
					err = fmt.Errorf("%s: %w", original.Label, err)
				}
				outcomes <- raceOutcome{profile: original, err: err}
				return
			}
			outcomes <- raceOutcome{core: core, checked: checked, profile: original}
		}(idx, p, origProfile)
	}

	var winner *raceOutcome
	var lastErr error
	for range wave {
		res := <-outcomes
		if res.err == nil && winner == nil && ctx.Err() == nil {
			w := res
			winner = &w
			cancelRace()
			continue
		}
		if res.core != nil {
			res.core.stop()
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	wg.Wait()
	if winner != nil {
		if ctx.Err() != nil {
			winner.core.stop()
			return nil, observedExit{}, aether.Profile{}, ctx.Err()
		}
		return winner.core, winner.checked, winner.profile, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, observedExit{}, aether.Profile{}, lastErr
}
