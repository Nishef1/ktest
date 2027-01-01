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
const sameMethodStagger = 2 * time.Second
const lateRaceWorkers = 2
const rememberedHeadStart = 5 * time.Second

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

func hedgeKey(p aether.Profile) string {
	var kept []string
	for i := 0; i < len(p.Args); i++ {
		if p.Args[i] == "--scan" {
			i++
			continue
		}
		kept = append(kept, p.Args[i])
	}
	return strings.Join(kept, "\x00")
}

func pickHedgeWave(attempts []aether.Profile, max int) (wave, rest []aether.Profile) {
	seen := make(map[string]bool, max)
	for i, p := range attempts {
		if key := hedgeKey(p); len(wave) < max && !seen[key] {
			seen[key] = true
			if i > 0 {
				p = aether.QuickScanProfile(p)
			}
			wave = append(wave, p)
			continue
		}
		rest = append(rest, p)
	}
	return wave, rest
}

func canParallelRace(o nativeOptions, attempts []aether.Profile) bool {
	if o.profile != nil || len(attempts) < 2 {
		return false
	}
	for _, p := range attempts[:min(parallelRaceWorkers, len(attempts))] {
		if len(aether.IdentityRequirements(p)) > 0 && !aether.ReadyIdentity(p, o.stateDir) {
			return false
		}
	}
	return true
}

func automaticMethod(method string) bool { return method == "" || method == "auto" }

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
	remembered bool,
	late <-chan []aether.Profile,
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

	outcomes := make(chan raceOutcome, len(wave)+lateRaceWorkers)
	advance := make(chan struct{}, len(wave)+lateRaceWorkers)
	var wg sync.WaitGroup
	start := func(idx int, orig aether.Profile, stagger time.Duration) {
		warm := remembered && idx == 0
		p := orig
		if !warm {
			p = aether.WithoutQuickReconnect(orig)
		}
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
				case <-advance:
					t.Stop()
				}
			}
			if err := raceCtx.Err(); err != nil {
				outcomes <- raceOutcome{profile: original, err: err}
				return
			}
			candidate := o
			candidate.profile = &profile
			candidate.identityChecks = nil
			candidate.skipGatewayMemory = !warm
			candidate.preferCachedIdentity = warm
			fail := func(err error) {
				outcomes <- raceOutcome{profile: original, err: err}
				advance <- struct{}{}
			}
			if profile.LocalCarrier() && candidate.carrier == "" && o.ensureCarrier != nil {
				address, err := o.ensureCarrier(ctx)
				if err != nil {
					fail(fmt.Errorf("optional Fast carrier: %w", err))
					return
				}
				candidate.carrier = address
			}
			if profile.ExitNode() != "" {
				candidate.carrier = ""
			}
			core, err := launchFn(raceCtx, "aether", candidate)
			if err != nil {
				fail(fmt.Errorf("%s: %w", original.Label, err))
				return
			}
			attempt, cancelAttempt := context.WithTimeout(raceCtx, aether.AttemptTimeout(profile)+15*time.Second)
			checked, err := waitFn(attempt, "aether", core)
			cancelAttempt()
			if err != nil {
				core.stop()
				if warm && raceCtx.Err() == nil && core.gatewayMemory != nil {
					core.gatewayMemory.invalidate()
				}
				if forced := original.Value("--exit-loc"); forced != "" {
					err = fmt.Errorf("%s (forced exit country %s can reject working WARP exits): %w", original.Label, forced, err)
				} else {
					err = fmt.Errorf("%s: %w", original.Label, err)
				}
				fail(err)
				return
			}
			outcomes <- raceOutcome{core: core, checked: checked, profile: original}
		}(idx, p, origProfile)
	}
	running := map[string]bool{}
	for idx, profile := range wave {
		running[hedgeKey(profile)] = true
		start(idx, profile, stagger)
	}

	var winner *raceOutcome
	var lastErr error
	for pending := len(wave); pending > 0; {
		var res raceOutcome
		select {
		case found := <-late:
			late = nil
			if winner != nil || ctx.Err() != nil {
				continue
			}
			joined := 0
			for _, p := range found {
				if joined < lateRaceWorkers && !running[hedgeKey(p)] {
					running[hedgeKey(p)] = true
					joined++
					pending++
					start(len(wave)+joined, aether.QuickScanProfile(p), 0)
				}
			}
			continue
		case res = <-outcomes:
			pending--
		}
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
