package mobilebridge

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

type automaticExit struct {
	ctx        context.Context
	cancel     context.CancelFunc
	once       sync.Once
	done       chan struct{}
	demand     chan struct{}
	changed    chan struct{}
	waiters    atomic.Int32
	grace      time.Duration
	hedge      time.Duration
	mode       string
	options    nativeOptions
	proxy      *smartproxy.Proxy
	historyKey string
	mu         sync.Mutex
	current    *nativeCore
	location   string
	attempt    func(context.Context, aether.Profile) (*nativeCore, observedExit, error)
	carrierMu  sync.Mutex
	carrier    *connectionsession.Session
	enrollMu   sync.Mutex // serialize only cold first-use WARP identity provisioning
}

type nativeHint struct {
	Key     string    `json:"key"`
	ID      string    `json:"id"`
	Checked time.Time `json:"checked"`
	Summary string    `json:"summary,omitempty"`
}

func mobileHistory(mode, dir string) (string, string) {
	network := currentRouteNetworkToken()
	if dir == "" || network == "" {
		return "", ""
	}
	sum := sha256.Sum256([]byte(network + "/" + mode))
	key := hex.EncodeToString(sum[:])
	return filepath.Join(dir, "routes-"+key+".json"), key
}

func newAutomaticExit(mode, libraryDir, stateDir, key string) *automaticExit {
	setAutoConnectStoreDir(stateDir)
	ctx, cancel := context.WithCancel(context.Background())
	a := &automaticExit{ctx: ctx, cancel: cancel, done: make(chan struct{}), demand: make(chan struct{}, 1), changed: make(chan struct{}), mode: mode, historyKey: key, grace: foreignExitGrace, hedge: hedgeDelay,
		options: nativeOptions{libraryDir: libraryDir, stateDir: filepath.Join(stateDir, "aether"), privateDir: stateDir}}
	if mode == "fast" {
		a.hedge = fastHedgeDelay
	}
	a.attempt = func(ctx context.Context, p aether.Profile) (*nativeCore, observedExit, error) {
		o, err := a.optionsForProfile(p)
		if err != nil {
			return nil, observedExit{}, err
		}
		releaseEnrollment := a.lockColdIdentity(p, o.stateDir)
		n, err := launchNative(ctx, mode, o)
		releaseEnrollment()
		if err != nil {
			return nil, observedExit{}, err
		}
		stop := context.AfterFunc(ctx, n.cancel)
		checked, err := waitNative(ctx, exitVerifyMode(mode, p.Method()), n)
		if !stop() && err == nil {
			err = ctx.Err()
		}
		if err != nil {
			n.stop()
			return nil, observedExit{}, err
		}
		if (mode == "aether" || mode == "balanced" || mode == "fast") && !p.Has("--tor-only") {
			if err := verifyExitUploadHealth(ctx, n.address, p); err != nil {
				n.stop()
				return nil, observedExit{}, err
			}
		}
		return n, checked, nil
	}
	return a
}

const (
	foreignExitGrace = 30 * time.Second
	exitHintLife     = 7 * 24 * time.Hour
)

const (
	hedgeWorkers   = 2
	hedgeDelay     = 30 * time.Second
	fastHedgeDelay = 8 * time.Second
)

func exitVerifyMode(mode, method string) string {
	switch {
	case strings.HasPrefix(method, "tor"):
		return "tor"
	case strings.HasPrefix(method, "psiphon"):
		return mode
	}
	return "aether"
}

func (a *automaticExit) lockColdIdentity(p aether.Profile, dir string) func() {
	if len(aether.IdentityRequirements(p)) == 0 || aether.ReadyIdentity(p, dir) {
		return func() {}
	}
	a.enrollMu.Lock()
	if aether.ReadyIdentity(p, dir) {
		a.enrollMu.Unlock()
		return func() {}
	}
	return a.enrollMu.Unlock
}

func (a *automaticExit) optionsForProfile(p aether.Profile) (nativeOptions, error) {
	o := a.options
	legacy := filepath.Join(o.privateDir, "automatic-exits")
	if _, err := aether.MigrateIdentityFiles(o.stateDir, legacy); err != nil {
		return o, fmt.Errorf("reconcile previous Android identities: %w", err)
	}
	o.profile = &p
	if p.LocalCarrier() {
		address, err := a.localCarrier()
		if err != nil {
			return o, err
		}
		o.carrier = address
	}
	return o, nil
}

func (a *automaticExit) localCarrier() (string, error) {
	a.carrierMu.Lock()
	defer a.carrierMu.Unlock()
	if a.carrier == nil {
		var err error
		a.carrier, err = connectionsession.StartLocalCarrierWithDNS(a.ctx, a.proxy, currentDNSOverride())
		if err != nil {
			return "", err
		}
	}
	return a.carrier.SOCKS.Addr().String(), nil
}

func (a *automaticExit) ensure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.ctx.Err() != nil {
		return a.ctx.Err()
	}
	a.waiters.Add(1)
	defer a.waiters.Add(-1)
	select {
	case a.demand <- struct{}{}:
	default:
	}
	a.once.Do(func() { go func() { defer close(a.done); a.run() }() })
	for {
		a.mu.Lock()
		changed := a.changed
		a.mu.Unlock()
		if a.proxy.HasWorkingExit() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.ctx.Done():
			return a.ctx.Err()
		case <-changed:
		}
	}
}

func (a *automaticExit) stop() { a.cancel(); a.once.Do(func() { close(a.done) }); <-a.done }

func (a *automaticExit) notifyChangedLocked() {
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *automaticExit) snapshotWithCandidates() (string, string, string, string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil {
		return "", "", "", "", 0
	}
	return a.current.address, a.current.method, a.location, a.current.tlsSummary, a.current.cdnCandidates
}

func (a *automaticExit) hintFile() string {
	return filepath.Join(a.options.stateDir, "preferred-"+a.historyKey+".json")
}

func (a *automaticExit) profiles() []aether.Profile {
	ech, ip := "", ""
	ctx, stop := context.WithTimeout(a.ctx, 3*time.Second)
	if currentAetherTLS().AutomaticShaping() && currentAetherTLS().Transport.Routes.ECHMode == "" {
		if config, edge, err := front.SharedCloudflareECH(ctx); err == nil {
			ech, ip = base64.StdEncoding.EncodeToString(config), edge
		}
	}
	stop()
	profiles, _ := aether.ParseProfiles(aether.DefaultProfiles, ech, ip)
	profiles = aether.ProfilesForMode(profiles, a.mode)
	if a.mode == "balanced" || (a.mode == "fast" && fastTorOn.Load()) {
		profiles = append(profiles, aether.Profile{Label: "Tor-only", Args: []string{"--tor-only"}})
	}
	shape, measured := mobileTLSShape(a.ctx, a.options.privateDir, a.mode != "psiphon" && a.mode != "tor")
	manualFragment := shape.Fragment != tlsshape.Auto
	profiles = shapeProfiles(profiles, shape, measured)
	if shape.AutomaticShaping() {
		profiles = aether.WithLocalCarriersOptions(aether.WithExitNodesOptions(profiles, manualFragment), manualFragment)
	}
	profiles = tlsshape.Order(profiles, measured)
	key := nativeTLSHistoryKey(a.options)
	if a.mode == "balanced" || a.mode == "fast" {
		profiles = restoreMeasuredAxisCandidate(profiles, a.options.privateDir, key, "auto", shape)
		profiles = restoreMeasuredSNICandidate(profiles, a.options.privateDir, key, shape.SNI)
		if manifest, err := aether.AndroidBundleManifest(); err == nil && tlsshape.SupportsModernCore(manifest.Version) {
			profiles = restoreMeasuredMTUCandidate(profiles, a.options.privateDir, key, "auto", shape.SNI)
		}
	}
	var hint nativeHint
	var lastVerified time.Time
	if raw, err := os.ReadFile(a.hintFile()); err == nil && len(raw) < 4096 && json.Unmarshal(raw, &hint) == nil && hint.Key == a.historyKey && hint.Key != "" && time.Since(hint.Checked) < exitHintLife && time.Until(hint.Checked) < time.Minute {
		for _, p := range profiles {
			if tlsshape.HistoryKey(p) == hint.ID {
				lastVerified = hint.Checked
				break
			}
		}
		sort.SliceStable(profiles, func(i, j int) bool {
			return tlsshape.HistoryKey(profiles[i]) == hint.ID && tlsshape.HistoryKey(profiles[j]) != hint.ID
		})
	}
	if a.mode == "balanced" || a.mode == "fast" {
		if index := measuredNativeIndexAfter(profiles, a.options.privateDir, key, "auto", lastVerified); index > 0 {
			winner := profiles[index]
			copy(profiles[1:index+1], profiles[:index])
			profiles[0] = winner
		}
	}
	if a.mode != "tor" && a.mode != "psiphon" {
		if !lastVerified.IsZero() {
			// Fast reconnect: do not block a fresh cached winner on the 4s classifier.
			// Reuse a cached profile immediately, or warm it in the background.
			if fw, ok := autoProfiles.Get(currentRouteNetworkToken()); ok {
				profiles = orderProfilesForFirewall(profiles, fw)
			} else {
				go func() { _ = classifyForActiveNetwork(a.ctx) }()
			}
		} else {
			fw := classifyForActiveNetwork(a.ctx)
			profiles = orderProfilesForFirewall(profiles, fw)
		}
	}
	if lastVerified.IsZero() {
		profiles = coreDefaultsFirst(profiles)
	}
	if a.mode == "fast" && fastExitOff.Load() {
		profiles = torOnly(profiles)
	}
	return profiles
}

func torOnly(profiles []aether.Profile) []aether.Profile {
	return slices.DeleteFunc(profiles, func(p aether.Profile) bool { return !p.Has("--tor-only") })
}

func coreDefaultsFirst(profiles []aether.Profile) []aether.Profile {
	plain := func(p aether.Profile) bool {
		transport := p.Transport()
		return (transport == "masque-h2" || transport == "masque-h3") && p.ChainFlag() == "" &&
			!p.Has("--masque-sni") && !p.Has("--upstream") && !p.Has("--ech") && !p.Has("-6") &&
			!p.Has("--tls-ciphers") && !p.Has("--fragment")
	}
	sort.SliceStable(profiles, func(i, j int) bool { return plain(profiles[i]) && !plain(profiles[j]) })
	return profiles
}

type nativeResult struct {
	core    *nativeCore
	checked observedExit
	profile aether.Profile
}

func (a *automaticExit) discover(profiles []aether.Profile) *nativeResult {
	profiles = aether.IndependentProfilesFirst(profiles)
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	results := make(chan nativeResult, 2)
	var mu sync.Mutex
	var workers sync.WaitGroup
	next := 0
	count := 2
	if a.mode == "balanced" {
		count = 3 // WARP, Psiphon and Tor must be able to bootstrap independently.
	}
	for worker := range count + hedgeWorkers {
		workers.Go(func() {
			if worker > 0 {
				delay := time.Duration(worker) * 200 * time.Millisecond
				if worker >= count {
					delay = time.Duration(worker-count+1) * a.hedge
				}
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			for ctx.Err() == nil {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= len(profiles) {
					return
				}
				p := profiles[i]
				budget := aether.AttemptTimeout(p) + 15*time.Second
				if p.Has("--tor-only") {
					budget = 7 * time.Minute
				}
				attempt, stop := context.WithTimeout(ctx, budget)
				n, checked, err := a.attempt(attempt, p)
				stop()
				if err != nil {
					continue
				}
				select {
				case results <- nativeResult{n, checked, p}:
				case <-ctx.Done():
					n.stop()
				}
				return
			}
		})
	}
	finished := make(chan struct{})
	go func() { workers.Wait(); close(results); close(finished) }()
	var selected, fallback *nativeResult
	var grace *time.Timer
	for r := range results {
		switch {
		case selected != nil || a.ctx.Err() != nil:
			r.core.stop()
		case a.mode != "balanced" || foreignRegion(r.checked):
			selected = &r
			cancel()
		case fallback == nil:
			fallback = &r
			grace = time.AfterFunc(a.grace, cancel)
		default:
			r.core.stop()
		}
	}
	<-finished
	if grace != nil {
		grace.Stop()
	}
	if selected == nil {
		selected = fallback
	} else if fallback != nil {
		fallback.core.stop()
	}
	if selected != nil && a.ctx.Err() != nil {
		selected.core.stop()
		return nil
	}
	return selected
}

func (a *automaticExit) waitForDemand() bool {
	for a.ctx.Err() == nil {
		if a.waiters.Load() > 0 {
			return true
		}
		select {
		case <-a.ctx.Done():
			return false
		case <-a.demand:
		}
	}
	return false
}

func (a *automaticExit) run() {
	defer func() {
		if a.carrier != nil {
			a.carrier.Stop()
		}
	}()
	profiles := a.profiles()
	lastWorking := ""
	refresh := func() {
		if a.ctx.Err() != nil {
			return
		}
		profiles = a.profiles()
		if lastWorking != "" {
			sort.SliceStable(profiles, func(i, j int) bool {
				return tlsshape.HistoryKey(profiles[i]) == lastWorking && tlsshape.HistoryKey(profiles[j]) != lastWorking
			})
		}
	}
	for a.ctx.Err() == nil {
		r := a.discover(profiles)
		if r == nil {
			timer := time.NewTimer(30 * time.Second)
			select {
			case <-a.ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
			if !a.waitForDemand() {
				return
			}
			refreshMobileTLSShape(a.ctx, a.options.privateDir, true)
			refresh()
			continue
		}
		name := "Exit: " + r.profile.Label
		if err := a.proxy.Add(smartproxy.Upstream{Name: name, Addr: r.core.address, Exit: true, IPv6Exit: r.core.warpExit, AIEligible: foreignRegion(r.checked), Late: true, Rank: 9, TCPOnly: r.profile.Has("--tor-only")}); err != nil {
			r.core.stop()
			continue
		}
		a.mu.Lock()
		a.current, a.location = r.core, r.checked.Region
		a.notifyChangedLocked()
		a.mu.Unlock()
		if a.historyKey != "" {
			raw, _ := json.Marshal(nativeHint{Key: a.historyKey, ID: tlsshape.HistoryKey(r.profile), Checked: time.Now()})
			_ = os.MkdirAll(a.options.stateDir, 0700)
			_ = os.WriteFile(a.hintFile(), raw, 0600)
		}
		a.watch(r.core)
		a.proxy.Remove(name)
		a.mu.Lock()
		a.current = nil
		a.location = ""
		a.notifyChangedLocked()
		a.mu.Unlock()
		r.core.stop()
		lastWorking = tlsshape.HistoryKey(r.profile)
		if !a.waitForDemand() {
			return
		}
		refresh()
	}
}

func (a *automaticExit) watch(n *nativeCore) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	failures := 0
	var lastHealthyProbeTraffic time.Time
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-n.done:
			return
		case <-tick.C:
			up := smartproxy.LastCoreUpstream(n.address)
			if !automaticExitNeedsProbe(up, smartproxy.LastCoreDownstream(n.address), time.Now(), lastHealthyProbeTraffic) {
				failures = 0
				continue
			}
			ctx, stop := context.WithTimeout(a.ctx, 10*time.Second)
			checked, err := n.verifyExit(ctx, exitVerifyMode(a.mode, n.method), n.address)
			stop()
			if err != nil {
				failures++
			} else {
				lastHealthyProbeTraffic = up
				failures = 0
				a.mu.Lock()
				if a.current == n {
					a.location = checked.Region
				}
				a.mu.Unlock()
			}
			if failures >= 2 || errors.Is(err, context.Canceled) {
				return
			}
		}
	}
}

func automaticExitNeedsProbe(up, down, now, lastHealthyProbeTraffic time.Time) bool {
	return !up.IsZero() && up.After(lastHealthyProbeTraffic) &&
		now.Sub(up) <= 2*time.Minute &&
		(down.IsZero() || (down.Before(up) && now.Sub(down) >= time.Minute))
}
