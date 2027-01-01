package mobilebridge

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

var (
	nativeSettingsMu sync.Mutex
	psiphonRegion    string
	viaAetherFirst   = false // Psiphon Auto is independent by default; WARP-first is explicit
)

func currentPsiphonRegion() string {
	nativeSettingsMu.Lock()
	defer nativeSettingsMu.Unlock()
	return psiphonRegion
}

func currentViaAetherFirst() bool {
	nativeSettingsMu.Lock()
	defer nativeSettingsMu.Unlock()
	return viaAetherFirst
}

// Retain a complete independent Psiphon attempt when Auto prefers WARP.
const ladderCDNReserve = 215 * time.Second

// Session ceilings are safety limits, not expected connection times. A cold
// explicit chain may need to register both independent WARP identities.
// Each candidate has its own shorter scan/handshake budget and can fail early.
func nativeStartupBudget(mode string, o *nativeOptions) time.Duration {
	if mode == "tor" {
		return 7 * time.Minute
	}
	if mode == "lantern" {
		return 2 * time.Minute
	}
	if mode == "mozilla" {
		return 45 * time.Second
	}
	if mode == "server" {
		return 75 * time.Second
	}
	if mode == "psiphon" && o.method != "psiphon-warp" {
		if (o.method == "" || o.method == "auto") && currentViaAetherFirst() {
			return 15 * time.Minute
		}
		return 12 * time.Minute
	}
	budget := 15 * time.Minute
	if mode == "psiphon" {
		budget = 25 * time.Minute
	}
	// Enrollment's own per-route timeouts total less than ten minutes per
	// protocol. Reserve that time only for an identity not already on disk.
	profiles, _ := aether.ParseProfiles(aether.DefaultProfiles, "", "")
	profiles = aether.FilterMethod(aether.ProfilesForMode(profiles, mode), o.method)
	missing := make(map[string]bool)
	for _, p := range profiles {
		req := aether.IdentityRequirements(p)
		if len(req) > 0 && !aether.ReadyIdentity(p, o.stateDir) {
			missing[req[0].Protocol] = true
		}
	}
	return budget + time.Duration(len(missing))*10*time.Minute
}

// launchPsiphonTorLadder tries independent Psiphon CDN profiles, or
// Psiphon-through-WARP first when explicitly requested and keys already
// exist. Each rung must prove a foreign exit before it is promoted. A
// failed Fast carrier is retried directly, not treated as an ISP failure.
func ladderProfilesForLaunch(mode, method, stateDir string) ([]aether.Profile, error) {
	profiles, err := aether.StandaloneProfiles(mode, method)
	if err != nil {
		return nil, err
	}
	if mode == "psiphon" && (method == "" || method == "auto") {
		var direct, chain []aether.Profile
		for _, p := range profiles {
			if p.ChainFlag() == "" {
				direct = append(direct, p)
			} else if aether.ReadyIdentity(p, stateDir) {
				// Do not spend the first attempt registering WARP keys
				// when the user only needs a standalone Psiphon exit.
				chain = append(chain, p)
			}
		}
		if currentViaAetherFirst() && len(chain) > 0 {
			profiles = append(chain, direct...)
		} else {
			profiles = direct
		}
	}
	return profiles, nil
}

// Apply TLS settings to the actual chain inventory, not a representative
// profile subsequently discarded by launchNative. Keep strict method order.
func shapeLadderProfiles(profiles []aether.Profile, options tlsshape.Options, measured *tlsshape.Result) []aether.Profile {
	var chain, direct []aether.Profile
	for _, p := range profiles {
		if p.ChainFlag() == "--psiphon" {
			chain = append(chain, p)
		} else {
			direct = append(direct, p)
		}
	}
	chain = tlsshape.Order(shapeProfiles(chain, options, measured), measured)
	return append(chain, direct...)
}

type ladderAttempt struct {
	profile aether.Profile
	carrier string
	quick   bool
}

const (
	quickPsiphonBudget = time.Minute
	quickPsiphonHold   = 6 * time.Second
	quickPsiphonProbe  = 8 * time.Second
)

func confirmStaysOpen(ctx context.Context, hold time.Duration, probe func(context.Context) (observedExit, error)) (observedExit, error) {
	var checked observedExit
	for range 2 {
		timer := time.NewTimer(hold)
		select {
		case <-ctx.Done():
			timer.Stop()
			return observedExit{}, ctx.Err()
		case <-timer.C:
		}
		probeCtx, cancel := context.WithTimeout(ctx, quickPsiphonProbe)
		var err error
		checked, err = probe(probeCtx)
		cancel()
		if err != nil {
			return observedExit{}, fmt.Errorf("the tunnel opened but stopped carrying traffic: %w", err)
		}
	}
	return checked, nil
}

func (a ladderAttempt) budget() time.Duration {
	if a.quick {
		return quickPsiphonBudget
	}
	return ladderAttemptBudget(a.profile)
}

func withQuickPsiphon(attempts []ladderAttempt) []ladderAttempt {
	first := 0
	for first < len(attempts) && attempts[first].profile.ChainFlag() != "" {
		first++
	}
	plain := ladderAttempt{profile: aether.Profile{Label: "Psiphon", Args: []string{"--psiphon-only"}}, quick: true}
	out := append([]ladderAttempt(nil), attempts[:first]...)
	return append(append(out, plain), attempts[first:]...)
}

func ladderCarriers(p aether.Profile, carrier string) []string {
	// Owned masks are started by launchNative itself. Do not replace a
	// measured mask with Fast, and never force UDP WARP through TCP.
	if carrier == "" || p.OwnedUpstream() || (p.ChainFlag() != "" && p.Transport() != "masque-h2") {
		return []string{""}
	}
	return []string{carrier, ""}
}

// Try one profile per independent WARP transport before slower/redundant
// variants. A Fast listener does not prove its upstream works; direct H2
// remains eligible. Each exact route appears at most once.
func planLadderAttempts(profiles []aether.Profile, carrier string) []ladderAttempt {
	var attempts []ladderAttempt
	seen := make(map[string]bool)
	add := func(p aether.Profile) {
		for _, c := range ladderCarriers(p, carrier) {
			key := strings.Join(p.Args, "\x00") + "\x00" + c
			if !seen[key] {
				seen[key] = true
				attempts = append(attempts, ladderAttempt{profile: p, carrier: c})
			}
		}
	}
	transports := make(map[string]bool)
	for _, p := range profiles {
		if p.ChainFlag() != "--psiphon" {
			continue
		}
		key := p.Transport()
		if p.Has("-6") {
			key += "/ipv6"
		}
		if !transports[key] {
			transports[key] = true
			add(aether.QuickScanProfile(p))
		}
	}
	for _, p := range profiles {
		add(p)
	}
	return attempts
}

// Standalone evidence never promotes a chain or overrides WARP-first ordering.
func preferRememberedStandalone(attempts []ladderAttempt, dir, key string) []ladderAttempt {
	hint, ok := freshNativeHint(dir, key)
	if !ok {
		return attempts
	}
	first := -1
	for i, attempt := range attempts {
		if attempt.profile.ChainFlag() != "" {
			continue
		}
		if first < 0 {
			first = i
		}
		if tlsshape.HistoryKey(memoryProfile(attempt.profile, attempt.carrier != "", false)) == hint.ID {
			out := append([]ladderAttempt(nil), attempts...)
			// Swap only standalone slots; chain attempts retain their positions.
			out[first], out[i] = out[i], out[first]
			return out
		}
	}
	return attempts
}

func ladderAttemptBudget(p aether.Profile) time.Duration {
	return aether.AttemptTimeout(p) + 15*time.Second
}

// Explicit methods never silently switch to a different exit. Only Auto has
// a deadline for its WARP-first phase so that CDN retains a complete attempt.
func launchPsiphonTorLadder(ctx context.Context, mode string, o nativeOptions) (*nativeCore, observedExit, error) {
	profiles, err := ladderProfilesForLaunch(mode, o.method, o.stateDir)
	if err != nil {
		return nil, observedExit{}, err
	}
	options, measured := mobileTLSShape(ctx, o.privateDir, false)
	profiles = eligibleOuterProfiles(shapeLadderProfiles(profiles, options, measured), currentOuterIPv6())
	attempts := planLadderAttempts(profiles, o.carrier)
	if options.Fragment != tlsshape.Auto {
		filtered := attempts[:0]
		for _, attempt := range attempts {
			if attempt.carrier != "" && attempt.profile.ChainFlag() != "" &&
				strings.HasSuffix(attempt.profile.Transport(), "-h2") {
				continue
			}
			filtered = append(filtered, attempt)
		}
		attempts = filtered
	}
	if mode == "psiphon" && (o.method == "" || o.method == "auto") {
		attempts = withQuickPsiphon(attempts)
	}
	outerKey, chainKey := sharedOuterHistoryKey(o), chainHistoryKey(o)
	attempts = preferRememberedChain(attempts, o.privateDir, outerKey, chainKey)
	standaloneKey := ""
	if mode == "psiphon" && chainKey != "" {
		standaloneKey = chainKey + "|standalone-v1"
		attempts = preferRememberedStandalone(attempts, o.privateDir, standaloneKey)
	}
	o.identityChecks = make(map[string]error)
	if mode == "psiphon" {
		o.profileHelp = &nativeProfileHelp{}
	}
	chainCtx := ctx
	if mode == "psiphon" && (o.method == "" || o.method == "auto") {
		if deadline, ok := ctx.Deadline(); ok {
			var cancel context.CancelFunc
			reserve := ladderCDNReserve
			if o.carrier != "" {
				// Leave room for both the optional carrier and the direct CDN route.
				reserve *= 2
			}
			chainCtx, cancel = context.WithDeadline(ctx, deadline.Add(-reserve))
			defer cancel()
		}
	}
	var failures []string
	chainExpired := false
	for i, route := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, observedExit{}, fmt.Errorf("%w; %s", err, strings.Join(failures, "; "))
		}
		p := route.profile
		parent := ctx
		if p.ChainFlag() == "--psiphon" {
			parent = chainCtx
			if parent.Err() != nil {
				if !chainExpired {
					failures = append(failures, "WARP-first phase expired; remaining chain routes untested")
					chainExpired = true
				}
				continue
			}
		}
		candidate := o
		candidate.carrier = route.carrier
		candidate.profile = &p
		candidate.preferCachedIdentity = i == 0
		name := "direct"
		if route.carrier != "" {
			name = "Fast carrier"
		} else if p.ExitNode() != "" {
			name = "measured TLS mask"
		}
		label := fmt.Sprintf("Attempt %d/%d: %s (%s)", i+1, len(attempts), p.Label, name)
		setNativeStartupDetail(mode, label+"; preparing identity")
		core, err := launchNative(parent, mode, candidate)
		if err == nil {
			setNativeStartupDetail(mode, label+"; waiting for tunnel and verified exit")
			attempt, cancel := context.WithTimeout(parent, route.budget())
			var checked observedExit
			checked, err = waitNative(attempt, mode, core)
			if err == nil && route.quick {
				checked, err = confirmStaysOpen(attempt, quickPsiphonHold, func(ctx context.Context) (observedExit, error) {
					return core.verifyExit(ctx, mode, core.address)
				})
			}
			cancel()
			if err == nil {
				if p.ChainFlag() == "--psiphon" && outerKey == sharedOuterHistoryKey(o) && chainKey == chainHistoryKey(o) {
					_ = saveNativeTLSHistory(o.privateDir, outerKey, memoryProfile(p, route.carrier != "", true))
					_ = saveNativeTLSHistory(o.privateDir, chainKey, memoryProfile(p, route.carrier != "", false))
				}
				if p.ChainFlag() == "" && standaloneKey != "" && chainKey == chainHistoryKey(o) {
					_ = saveNativeTLSHistory(o.privateDir, standaloneKey, memoryProfile(p, route.carrier != "", false))
				}
				return core, checked, nil
			}
			core.stop()
		}
		failures = append(failures, fmt.Sprintf("%s: %v", label, err))
	}
	return nil, observedExit{}, fmt.Errorf("%s did not connect: %s", mode, strings.Join(failures, "; "))
}
