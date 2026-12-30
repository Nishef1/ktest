package mobilebridge

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/autoconnect"
	"github.com/Nishef1/ktest/internal/edges"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/exitnode"
	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

type nativeOptions struct {
	method, libraryDir, stateDir string
	// viaFast carries Aether through a private Fast proxy (carrier address).
	viaFast       bool
	privateDir    string
	carrier       string
	ensureCarrier func(context.Context) (string, error)
	profile       *aether.Profile // automatic discovery preserves exact variants
	// Only sequential session launchers set this map. Parallel discovery
	// deliberately keeps its existing identity serialization.
	identityChecks       map[string]error
	preferCachedIdentity bool
	profileHelp          *nativeProfileHelp
	diagnostic           bool
	skipGatewayMemory    bool
}

// Session-owned cache, used only by the sequential Aether/Psiphon launchers.
// Every launch still validates its effective profile against the same executable.
type nativeProfileHelp struct {
	binary string
	help   string
}

func inspectNativeProfiles(ctx context.Context, cache *nativeProfileHelp, binary string, profiles []aether.Profile) ([]aether.Profile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cache == nil {
		return aether.InspectProfiles(ctx, binary, profiles)
	}
	if cache.binary != binary || cache.help == "" {
		help, err := aether.InspectProfileHelp(ctx, binary)
		if err != nil {
			return nil, err
		}
		cache.binary, cache.help = binary, help
	}
	return aether.SupportedProfiles(profiles, cache.help), nil
}

func nativeSelectionUsesECH(method string) bool {
	return method == "" || method == "auto" || aether.UsesMASQUE(method)
}

type nativeCore struct {
	address              string
	method               string
	requestedCountry     string
	tlsSummary           string
	cancel               context.CancelFunc
	done                 chan struct{}
	err                  error // read only after done closes
	log                  *stageLog
	advanceOnScanFailure bool // automatic MASQUE attempts yield after a full native scan fails
	usesExternalCarrier  bool
	gatewayMemory        *nativeGatewayMemory
	diagnostic           bool
	cdnCandidates        int
}

// StartNativeProxy runs the packaged Aether core, including its existing Tor
// and Psiphon backends. The core owns enrollment, gateway scans and reconnect;
// KTest owns process lifetime and the existing fail-closed route policy.
// Both paths come from Android ApplicationInfo/filesDir, never a download.
func StartNativeProxy(mode, method, libraryDir, stateDir string) (string, error) {
	if mode != "aether" && mode != "tor" && mode != "psiphon" && mode != "lantern" && mode != "mozilla" {
		return "", errors.New("managed native startup requires Aether, Mozilla, Tor, Psiphon or Lantern mode")
	}
	return startProxy(mode, "", &nativeOptions{
		method: method, libraryDir: libraryDir, stateDir: stateDir,
		privateDir: nativePrivateDir(stateDir),
	}, "")
}

func nativePrivateDir(stateDir string) string {
	clean := filepath.Clean(stateDir)
	if !filepath.IsAbs(clean) || filepath.Base(clean) != "aether" {
		return ""
	}
	return filepath.Dir(clean)
}

func nativeProfile(mode, method string, viaFast bool) (aether.Profile, error) {
	return nativeProfileWithPrivateDir(mode, method, viaFast, "")
}

func nativeProfileWithPrivateDir(mode, method string, viaFast bool, privateDir string) (aether.Profile, error) {
	if !aether.ValidMethod(method) {
		return aether.Profile{}, errors.New("unknown Aether method")
	}
	if mode == "tor" {
		if method != "" && method != "auto" {
			return aether.Profile{}, errors.New("Tor uses its dedicated Aether backend")
		}
		return aether.Profile{Label: "Tor-only", Args: []string{"--tor-only"}}, nil
	}
	profiles, err := aether.ParseProfiles(aether.DefaultProfiles, "", "")
	if err != nil {
		return aether.Profile{}, err
	}
	// Filter the requested backend before applying MASQUE-only TLS shaping.
	// Android's connection path uses saved calibration only; measuring is an
	// explicit Settings action, never an implicit startup delay.
	profiles = aether.FilterMethod(aether.ProfilesForMode(profiles, mode), method)
	if len(profiles) == 0 {
		return aether.Profile{}, errors.New("selected method is incompatible with this mode")
	}
	shape, measured := mobileTLSShape(context.Background(), privateDir, false)
	profiles = shapeProfiles(profiles, shape, measured)
	if viaFast && mode == "aether" && shape.AutomaticShaping() && shape.Fragment == tlsshape.Auto {
		profiles = tcpCarriedProfiles(profiles)
		if len(profiles) == 0 {
			return aether.Profile{}, errors.New("no compatible TCP/HTTP2 profile can use the local anti-DPI carrier")
		}
	}
	profiles = tlsshape.Order(profiles, measured)
	if len(profiles) == 0 {
		return aether.Profile{}, errors.New("selected method is incompatible with this mode")
	}
	// This helper returns one representative profile for catalog/validation
	// callers. Aether session startup scans every compatible profile of the
	// selected method, including IPv4/IPv6 and ECH/non-ECH variants.
	return profiles[0], nil
}

// nativeAutoCandidates keeps independent WARP transports eligible, not just
// Psiphon/Tor substitutes. When a local carrier is available it adds separate
// H2 variants while retaining direct H3/WireGuard profiles.
func nativeAutoCandidates(viaCarrier bool) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECH(viaCarrier, "", "")
}

func nativeAutoCandidatesWithECH(viaCarrier bool, ech, ip string) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECHAndPrivateDir(viaCarrier, ech, ip, "")
}

func nativeAutoCandidatesWithECHAndPrivateDir(viaCarrier bool, ech, ip, privateDir string) ([]aether.Profile, error) {
	profiles, err := aether.ParseProfiles(aether.DefaultProfiles, ech, ip)
	if err != nil {
		return nil, err
	}
	profiles = aether.ProfilesForMode(profiles, "aether")
	shape, measured := mobileTLSShape(context.Background(), privateDir, false)
	profiles = shapeProfiles(profiles, shape, measured)
	if viaCarrier && shape.AutomaticShaping() {
		// Auto must keep direct H3/WireGuard profiles eligible and add
		// separate local-carrier variants only for compatible TCP/H2 methods.
		profiles = aether.WithLocalCarriersOptions(profiles, shape.Fragment != tlsshape.Auto)
	}
	profiles = tlsshape.Order(profiles, measured)
	var candidates []aether.Profile
	for _, p := range profiles {
		if p.Psiphon() || p.Has("--tor-only") {
			continue
		}
		candidates = append(candidates, p)
	}
	if len(candidates) == 0 {
		return nil, errors.New("no compatible WARP transport for this carrier")
	}
	// The native startup budget is shared across candidates. Probe the
	// simplest, no-ECH profile of each independent transport first — and when
	// Fast/exit-node carriers are present, include one carried H2 and one
	// udp-stun / udp-noise H3/WireGuard variant in the first wave so anti-DPI carriers
	// are never starved behind direct variants.
	methods := make(map[string]bool)
	carriedMethods := make(map[string]bool)
	exitNodeMethods := make(map[string]bool)
	ordered := make([]aether.Profile, 0, len(candidates))
	taken := make([]bool, len(candidates))
	for i, p := range candidates {
		if p.Has("--ech") {
			continue
		}
		key := p.Method()
		if p.Has("-6") {
			key += "/ipv6"
		}
		switch {
		case p.LocalCarrier():
			if carriedMethods[key] {
				continue
			}
			carriedMethods[key] = true
		case p.ExitNode() != "":
			if exitNodeMethods[key] {
				continue
			}
			exitNodeMethods[key] = true
		default:
			if methods[key] {
				continue
			}
			methods[key] = true
		}
		taken[i] = true
		ordered = append(ordered, p)
	}
	for i, p := range candidates {
		if !taken[i] {
			ordered = append(ordered, p)
		}
	}
	return ordered, nil
}

// nativeProfilesForSelection keeps an explicit method inside its own transport
// family while allowing IPv4, IPv6, ECH and non-ECH profile variants to be tried.
// If the user explicitly enables the Fast carrier, only owned TCP/H2 variants
// remain; UDP/H3 and WireGuard are never silently forced through TCP.
func nativeProfilesForSelection(profiles []aether.Profile, method string, viaFast bool) ([]aether.Profile, error) {
	if method != "" && method != "auto" {
		profiles = aether.FilterMethod(profiles, method)
		if viaFast {
			// Fast is an optional TCP/H2 carrier, not a transport filter.
			// Keep direct H2, H3 and WireGuard candidates as fallbacks.
			var carried, direct []aether.Profile
			for _, p := range profiles {
				if p.LocalCarrier() {
					carried = append(carried, p)
				} else {
					direct = append(direct, p)
				}
			}
			profiles = nil
			for i := 0; i < max(len(carried), len(direct)); i++ {
				if i < len(carried) {
					profiles = append(profiles, carried[i])
				}
				if i < len(direct) {
					profiles = append(profiles, direct[i])
				}
			}
		}
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("no compatible Aether profile for selected method %q", method)
	}
	return profiles, nil
}

func nativeAdaptiveCandidates(viaCarrier bool, ech, ip, privateDir, method string) ([]aether.Profile, error) {
	profiles, err := nativeAutoCandidatesWithECHAndPrivateDir(viaCarrier, ech, ip, privateDir)
	if err != nil {
		return nil, err
	}
	profiles = eligibleOuterProfiles(profiles, currentOuterIPv6())
	profiles, err = nativeProfilesForSelection(profiles, method, viaCarrier)
	if err != nil {
		return nil, err
	}
	shape := currentAetherTLS()
	if !shape.AutomaticShaping() {
		return profiles, nil
	}
	return aether.WithExitNodesOptions(profiles, shape.Fragment != tlsshape.Auto), nil
}

func nativeAutoAttemptProfiles(profiles []aether.Profile) []aether.Profile {
	var quick []aether.Profile
	seen := map[string]bool{}
	for _, p := range profiles {
		// A carried H2 profile is a distinct bootstrap route from direct H2.
		// Give it a quick pass too, without starving direct H3/WireGuard.
		key := p.Method()
		if p.Has("-6") {
			key += "/ipv6"
		}
		if p.LocalCarrier() {
			key += "/local-carrier"
		} else if p.ExitNode() != "" {
			key += "/" + p.ExitNode()
		}
		if seen[key] {
			continue
		}
		launch := aether.QuickScanProfile(p)
		if launch.ID() != p.ID() {
			quick = append(quick, launch)
			seen[key] = true
		}
	}
	return append(quick, profiles...)
}

// launchVerifiedNativeProfiles reuses Aether's own gateway scan for each
// candidate. Auto can try independent WARP transports; an explicit method has
// already been filtered to that transport. Failed processes stop before the
// next IPv4/IPv6, ECH/non-ECH or compatible carrier candidate starts.
func launchVerifiedNativeProfiles(ctx context.Context, o nativeOptions) (*nativeCore, observedExit, error) {
	// Calibration is explicit. On a warm connection, try the known route
	// before spending any traffic on optional discovery.
	memoryKey := sharedOuterHistoryKey(o)
	hintKey := nativeTLSHistoryKey(o)
	outerHint, outerKnown := freshNativeHint(o.privateDir, memoryKey)
	exactHint, exactKnown := freshNativeHint(o.privateDir, hintKey)
	allowECH := currentAetherTLS().AutomaticShaping() && nativeSelectionUsesECH(o.method) && currentAetherTLS().Transport.Routes.ECHMode == ""
	// A history record is not a warm route unless it matches a currently
	// eligible profile. In particular an ECH winner needs fresh discovery
	// data before it can be reconstructed from the current inventory.
	viaCarrier := o.carrier != "" || o.ensureCarrier != nil
	directKey := nativeTLSHistoryKeyForCarrier(o.privateDir, currentAetherTLS(), false)
	measuredIndex := func(profiles []aether.Profile) int {
		if index := measuredNativeIndex(profiles, o.privateDir, hintKey, o.method); index >= 0 {
			return index
		}
		if viaCarrier && directKey != hintKey {
			return measuredNativeIndexAfter(profiles, o.privateDir, directKey, o.method, compatibleLiveTime(profiles, o.privateDir, hintKey))
		}
		return -1
	}
	build := func(ech, ip string) ([]aether.Profile, error) {
		profiles, err := nativeAdaptiveCandidates(viaCarrier, ech, ip, o.privateDir, o.method)
		if err != nil {
			return nil, err
		}
		shape := currentAetherTLS()
		sni := shape.SNI
		profiles = restoreMeasuredAxisCandidate(profiles, o.privateDir, hintKey, o.method, shape)
		if viaCarrier && directKey != hintKey {
			profiles = restoreMeasuredAxisCandidate(profiles, o.privateDir, directKey, o.method, shape)
		}
		profiles = restoreMeasuredSNICandidate(profiles, o.privateDir, hintKey, sni)
		if viaCarrier && directKey != hintKey {
			profiles = restoreMeasuredSNICandidate(profiles, o.privateDir, directKey, sni)
		}
		if manifest, err := aether.AndroidBundleManifest(); err == nil && tlsshape.SupportsModernCore(manifest.Version) {
			profiles = restoreMeasuredMTUCandidate(profiles, o.privateDir, hintKey, o.method, sni)
			if viaCarrier && directKey != hintKey {
				profiles = restoreMeasuredMTUCandidate(profiles, o.privateDir, directKey, o.method, sni)
			}
		}
		return nativeAutoAttemptProfiles(profiles), nil
	}
	attempts, err := build("", "")
	if err != nil {
		return nil, observedExit{}, err
	}
	warm := hasRememberedNativeRoute(attempts, outerHint, outerKnown, exactHint, exactKnown)
	if measuredIndex(attempts) >= 0 {
		warm = true
	}
	recoverSNI := nativeSNIRecoveryEligible(o.method, currentAetherTLS())
	if !warm && nativeTLSCalibrationEligible(o.method, currentAetherTLS()) && refreshMobileTLSShape(ctx, o.privateDir, false) {
		if fresh, err := build("", ""); err == nil {
			attempts = fresh
		}
	}
	if !warm && allowECH {
		ech, ip := discoverNativeECH(ctx)
		if ech != "" {
			if discovered, err := build(ech, ip); err == nil {
				attempts = discovered
			}
		}
	}
	// A fully matched route outranks a shared outer hint from another mode.
	if !warm && (o.method == "" || o.method == "auto") && o.profile == nil {
		if fw, ok := autoProfiles.Get(currentRouteNetworkToken()); ok {
			attempts = orderProfilesForFirewall(attempts, fw)
		} else {
			attempts = orderProfilesForFirewall(attempts, classifyForActiveNetwork(ctx))
		}
	}
	attempts = preferSharedOuterProfiles(attempts, o.privateDir, memoryKey)
	attempts = preferNativeTLSHistory(attempts, o.privateDir, hintKey)
	if index := measuredIndex(attempts); index > 0 {
		winner := attempts[index]
		copy(attempts[1:index+1], attempts[:index])
		attempts[0] = winner
	}
	var lastErr error
	refreshedAfterFailure := false
	o.identityChecks = make(map[string]error)
	o.profileHelp = &nativeProfileHelp{}
	// When no warm winner is known on Auto and the identity is already enrolled,
	// race up to 3 distinct transports simultaneously so H3 wins in seconds
	// instead of waiting sequentially behind failing H2/WG.
	if !warm && canParallelRace(o, attempts) {
		wave, rest := pickRaceWave(attempts, parallelRaceWorkers)
		if len(wave) >= 2 {
			core, checked, winner, raceErr := raceNativeProfiles(ctx, o, wave, parallelRaceStagger, launchNative, waitNative)
			if raceErr == nil {
				if hintKey == nativeTLSHistoryKey(o) {
					_ = saveNativeTLSHistory(o.privateDir, hintKey, winner)
				}
				if memoryKey == sharedOuterHistoryKey(o) {
					_ = saveNativeTLSHistory(o.privateDir, memoryKey, memoryProfile(winner, false, true))
				}
				recordAutoConnectEvent(autoconnect.Event{
					Stage:    autoconnect.StageConnected,
					Message:  "Connected via " + winner.Label,
					RecipeID: winner.Label,
					Label:    winner.Label,
					At:       time.Now(),
				})
				return core, checked, nil
			}
			lastErr = raceErr
			attempts = rest
		}
	}
	for i := 0; i < len(attempts) || (i == 1 && warm && allowECH); i++ {
		if i == 1 && warm && allowECH {
			// The remembered route did not connect. Discover independent ECH
			// once, as a fallback, without repeating existing candidates.
			ech, ip := discoverNativeECH(ctx)
			if ech != "" {
				if extra, err := nativeAdaptiveCandidates(viaCarrier, ech, ip, o.privateDir, o.method); err == nil {
					seen := make(map[string]bool)
					for _, p := range attempts {
						seen[tlsshape.HistoryKey(p)] = true
					}
					for _, p := range extra {
						if !seen[tlsshape.HistoryKey(p)] {
							attempts = append(attempts, p)
							seen[tlsshape.HistoryKey(p)] = true
						}
					}
				}
			}
		}
		if i >= len(attempts) {
			break
		}
		profile := attempts[i]
		if err := ctx.Err(); err != nil {
			return nil, observedExit{}, err
		}
		setNativeStartupDetail("aether", fmt.Sprintf("Testing %d/%d · %s", i+1, len(attempts), profile.Label))
		candidate := o
		candidate.profile = &profile
		candidate.preferCachedIdentity = i == 0
		if profile.LocalCarrier() && candidate.carrier == "" && o.ensureCarrier != nil {
			address, err := o.ensureCarrier(ctx)
			if err != nil {
				lastErr = fmt.Errorf("optional Fast carrier: %w", err)
				continue
			}
			candidate.carrier = address
		}
		if profile.ExitNode() != "" {
			// This measured mask must not be replaced by Fast's carrier.
			candidate.carrier = ""
		}
		// Provision once per identity in the session. The scan/tunnel clock
		// starts after registration, not before it.
		core, err := launchNative(ctx, "aether", candidate)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", profile.Label, err)
			continue
		}
		setNativeStartupDetail("aether", fmt.Sprintf("Verifying %d/%d · %s", i+1, len(attempts), profile.Label))
		attempt, cancel := context.WithTimeout(ctx, aether.AttemptTimeout(profile)+15*time.Second)
		checked, err := waitNative(attempt, "aether", core)
		cancel()
		if err == nil {
			if hintKey == nativeTLSHistoryKey(o) {
				_ = saveNativeTLSHistory(o.privateDir, hintKey, profile)
			}
			if memoryKey == sharedOuterHistoryKey(o) {
				_ = saveNativeTLSHistory(o.privateDir, memoryKey, memoryProfile(profile, false, true))
			}
			return core, checked, nil
		}
		core.stop()
		if ctx.Err() == nil && core.gatewayMemory != nil {
			core.gatewayMemory.invalidate()
		}
		if forced := profile.Value("--exit-loc"); forced != "" {
			lastErr = fmt.Errorf("%s (forced exit country %s can reject working WARP exits; try Auto or Gool/Psiphon): %w", profile.Label, forced, err)
		} else {
			lastErr = fmt.Errorf("%s: %w", profile.Label, err)
		}
		if recoverSNI && !refreshedAfterFailure && strings.HasSuffix(profile.Transport(), "-h2") && ctx.Err() == nil {
			refreshedAfterFailure = true
			if refreshMobileTLSShape(ctx, o.privateDir, true) {
				if fresh, err := build("", ""); err == nil {
					attempts = mergeNativeAttempts(attempts, i+1, fresh)
				}
			}
		}
	}
	selection := o.method
	if selection == "" || selection == "auto" {
		selection = "Auto"
	}
	return nil, observedExit{}, fmt.Errorf("no Aether %s profile passed HTTPS carrier verification: %w", selection, lastErr)
}

func mergeNativeAttempts(attempts []aether.Profile, tried int, fresh []aether.Profile) []aether.Profile {
	out := append([]aether.Profile(nil), attempts[:tried]...)
	seen := make(map[string]bool, len(attempts)+len(fresh))
	for _, p := range out {
		seen[tlsshape.HistoryKey(p)] = true
	}
	for _, group := range [][]aether.Profile{fresh, attempts[tried:]} {
		for _, p := range group {
			key := tlsshape.HistoryKey(p)
			if !seen[key] {
				out = append(out, p)
				seen[key] = true
			}
		}
	}
	return out
}

func hasRememberedNativeRoute(attempts []aether.Profile, outerHint nativeHint, outerKnown bool, exactHint nativeHint, exactKnown bool) bool {
	for _, p := range attempts {
		if (outerKnown && tlsshape.HistoryKey(memoryProfile(p, false, true)) == outerHint.ID) ||
			(exactKnown && tlsshape.HistoryKey(p) == exactHint.ID) {
			return true
		}
	}
	return false
}

func discoverNativeECH(ctx context.Context) (string, string) {
	discoveryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if cfg, address, err := front.SharedCloudflareECH(discoveryCtx); err == nil {
		return base64.StdEncoding.EncodeToString(cfg), address
	}
	return "", ""
}

func launchNative(ctx context.Context, mode string, o nativeOptions) (*nativeCore, error) {
	var p aether.Profile
	var err error
	if o.profile != nil {
		p = *o.profile
	} else {
		p, err = nativeProfileWithPrivateDir(mode, o.method, o.carrier != "", o.privateDir)
	}
	if err != nil {
		return nil, err
	}
	paths, err := aether.AndroidBundlePaths(o.libraryDir, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(o.stateDir) || filepath.Clean(o.stateDir) == filepath.Clean(o.libraryDir) {
		return nil, errors.New("native state requires a separate absolute private directory")
	}
	if err := os.MkdirAll(o.stateDir, 0700); err != nil {
		return nil, fmt.Errorf("native private state: %w", err)
	}
	if filepath.Base(o.stateDir) == "aether" {
		legacy := filepath.Join(filepath.Dir(o.stateDir), "automatic-exits")
		if _, err := aether.MigrateIdentityFiles(o.stateDir, legacy); err != nil {
			return nil, fmt.Errorf("migrate existing Android WARP identity: %w", err)
		}
	}
	supported, err := inspectNativeProfiles(ctx, o.profileHelp, paths.Aether, []aether.Profile{p})
	if err != nil {
		return nil, err
	}
	if len(supported) == 0 {
		return nil, errors.New("packaged Aether does not support this profile")
	}
	// InspectProfiles normalizes renamed Aether CLI flags for this exact
	// binary. Launch the accepted profile, not its pre-normalized template.
	p = supported[0]
	// Identity bootstrap precedes gateway probing, not the user's VPN
	// permission flow. It is a bounded, best-effort anti-DPI registration
	// attempt; no helper may silently become the user's final exit method.
	if err := ensureNativeIdentity(ctx, o, paths, p); err != nil {
		return nil, fmt.Errorf("WARP identity setup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var gatewayMemory *nativeGatewayMemory
	if !o.skipGatewayMemory {
		gatewayMemory = gatewayMemoryFor(o, p)
		if gatewayMemory != nil {
			gatewayMemory.restore()
		}
	}
	if region := aether.WithPsiphonRegion(p, currentPsiphonRegion()); region.Has("--psiphon-region") && !p.Has("--psiphon-region") {
		if ok, inspectErr := inspectNativeProfiles(ctx, o.profileHelp, paths.Aether, []aether.Profile{region}); inspectErr == nil && len(ok) > 0 {
			p = ok[0]
		}
	}
	cdnCandidates := 0
	if p.Psiphon() && p.Value("--psiphon-mode") == "cdn" && p.Value("--psiphon-cdn-sets") == "" &&
		!p.Has("--psiphon-cdn-ips") && !p.Has("--upstream") && o.carrier == "" && realPrivateDirectory(o.privateDir) &&
		len(psiphonEdges(p, o.privateDir)) == 0 {
		if dir, dirErr := cdnPrivateDirectory(o.privateDir); dirErr == nil {
			setNativeStartupDetail(mode, "Checking CDN candidates on this network")
			edges.PrepareVerified(ctx, dir, cdnCacheNetwork(), []string{"cloudflare", "fastly"}, cdnCacheNetwork)
		}
	}
	if edges := psiphonEdges(p, o.privateDir); len(edges) > 0 {
		// Edges this network verified in CDN scans are tried first by
		// Psiphon's fronting; its own built-in lists still follow.
		withEdges := aether.Profile{Label: p.Label, Args: append(append([]string(nil), p.Args...), "--psiphon-cdn-ips", strings.Join(edges, ",")), MTU: p.MTU}
		if ok, inspectErr := inspectNativeProfiles(ctx, o.profileHelp, paths.Aether, []aether.Profile{withEdges}); inspectErr == nil && len(ok) > 0 {
			p = ok[0]
			cdnCandidates = len(edges)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	address := listener.Addr().String()
	_ = listener.Close() // Aether binds its own socket; no inherited-fd API.
	args := paths.ProfileArgs(p, port, o.stateDir)
	attachCarrier := o.carrier != "" && !p.Has("--upstream") && mode != "aether" &&
		(p.Psiphon() || p.Has("--tor-only") || strings.HasSuffix(p.Transport(), "-h2"))
	usesExternalCarrier := o.carrier != "" && (p.LocalCarrier() || attachCarrier)
	var ownedNodeCancel context.CancelFunc
	if preset := p.ExitNode(); preset != "" {
		mask, err := exitnode.Preset(preset)
		if err != nil {
			return nil, err
		}
		nodeCtx, stop := context.WithCancel(context.Background())
		node, err := exitnode.Start(nodeCtx, "127.0.0.1:0", mask)
		if err != nil {
			stop()
			return nil, err
		}
		ownedNodeCancel = func() { stop(); node.Stop() }
		o.carrier = node.Addr()
	}
	launched := false
	defer func() {
		if !launched && ownedNodeCancel != nil {
			ownedNodeCancel()
		}
	}()
	if p.OwnedUpstream() {
		args, err = aether.BindLocalCarrier(args, o.carrier)
		if err != nil {
			return nil, err
		}
	} else if attachCarrier {
		// Fast carries standalone Psiphon/Tor and WARP-over-H2 chains only.
		// H3 and WireGuard chains cannot cross a TCP-only SOCKS carrier.
		args = append(args, "--upstream", "socks5://"+o.carrier)
	}
	if args, err = aether.ExposeChain(p, args, port); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	cleanupDNS := func() {}
	if p.Psiphon() && !p.Has("--psiphon-config") {
		path, cleanup, err := preparePsiphonDNS(runCtx, o.stateDir, p.ID())
		if err != nil {
			cancel()
			return nil, fmt.Errorf("native Psiphon DNS bootstrap: %w", err)
		}
		cleanupDNS = cleanup
		args = append(args, "--psiphon-config", path)
	}
	requestedCountry := p.Value("--exit-loc")
	if requestedCountry == "" && (p.Psiphon() || p.ChainFlag() == "--psiphon") {
		requestedCountry = p.Value("--psiphon-region")
	}
	n := &nativeCore{address: address, method: p.Method(), requestedCountry: requestedCountry, tlsSummary: tlsshape.ActiveSummary(p), cancel: cancel, done: make(chan struct{}), log: newStageLog()}
	launched = true
	n.usesExternalCarrier = usesExternalCarrier
	n.gatewayMemory = gatewayMemory
	n.diagnostic = o.diagnostic
	n.cdnCandidates = cdnCandidates
	n.advanceOnScanFailure = (mode == "aether" || p.ChainFlag() == "--psiphon") && o.profile != nil && !p.Has("--peer") && !p.Has("--wg-peer") &&
		(p.Transport() == "masque-h2" || p.Transport() == "masque-h3" || p.Transport() == "wireguard")
	go func() {
		defer close(n.done)
		defer cleanupDNS()
		if ownedNodeCancel != nil {
			defer ownedNodeCancel()
		}
		// Raw native output can contain identifiers or credentials. Only
		// redacted warnings reach the UI; nothing goes to logcat or storage.
		n.err = aether.RunWithMTU(runCtx, paths.Aether, args, p.RequestedMTU(), n.log)
	}()
	return n, nil
}

// psiphonEdges are recently verified CDN edges of providers Psiphon fronts
// through, best providers first, bounded so the command line stays short.
func psiphonEdges(p aether.Profile, privateDir string) []string {
	if !p.Psiphon() || p.Has("--psiphon-cdn-ips") || privateDir == "" {
		return nil
	}
	var out []string
	for _, provider := range []string{"akamai", "cloudflare", "fastly", "cloudfront"} {
		for _, ip := range loadVerifiedCDNEdges(privateDir, provider) {
			if len(out) == 40 {
				return out
			}
			out = append(out, ip)
		}
	}
	return out
}

func (n *nativeCore) stop() {
	n.cancel()
	<-n.done // shared runner bounds Wait and terminates owned descendants
}

func verifyModeUpstream(ctx context.Context, mode, address string) (observedExit, error) {
	verify := verifyLocalUpstream
	if mode == "aether" {
		// Like the desktop and PattNG: a working WARP counts even when its IP
		// geolocates to Iran; AI stays on foreign exits (connectionpolicy).
		verify = verifyLocalCarrier
	}
	checked, err := verify(ctx, address)
	if err == nil && mode == "tor" {
		err = egresscheck.ProbeTorExit(ctx, checked.Address)
	}
	return checked, err
}

func (n *nativeCore) verifyExit(ctx context.Context, mode, address string) (observedExit, error) {
	if n.requestedCountry == "" {
		return verifyModeUpstream(ctx, mode, address)
	}
	checked, err := checkLocalUpstream(ctx, address, func(ctx context.Context, socks string) (string, string, error) {
		return egresscheck.ProbeRequestedLocation(ctx, socks, n.requestedCountry)
	})
	if err == nil && mode != "aether" && !foreignRegion(checked) {
		return observedExit{}, errors.New("requested country does not satisfy the selected mode's foreign exit policy")
	}
	if err == nil && mode == "tor" {
		err = egresscheck.ProbeTorExit(ctx, checked.Address)
	}
	return checked, err
}

func waitNative(ctx context.Context, mode string, n *nativeCore) (observedExit, error) {
	checked, err := waitNativeWithProbe(ctx, mode, n, n.verifyExit)
	if err == nil && n.gatewayMemory != nil && !n.diagnostic {
		n.gatewayMemory.saveVerified()
	}
	if err != nil && n.log != nil {
		if last := n.log.last(); last != "" {
			err = fmt.Errorf("%w; core said: %s", err, last)
		}
	}
	return checked, err
}

// The probe can complete just as an owned Aether process exits. Never accept
// the observed foreign IP alone as evidence of an *active* local transport.
func waitNativeWithProbe(ctx context.Context, mode string, n *nativeCore, probe func(context.Context, string, string) (observedExit, error)) (observedExit, error) {
	var lastErr error
	var readySignal, failedSignal <-chan struct{}
	if n.log != nil {
		readySignal = n.log.readySignal
		if n.advanceOnScanFailure {
			failedSignal = n.log.failedSignal
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return observedExit{}, fmt.Errorf("native startup canceled or timed out; the selected method or verification endpoint may be unreachable (last check: %v): %w", lastErr, err)
		}
		if n.advanceOnScanFailure && n.log.failedScan() {
			return observedExit{}, errors.New("native gateway scan found no usable MASQUE gateway; trying another profile (remaining candidates are untested)")
		}
		select {
		case <-n.done:
			if n.err != nil {
				return observedExit{}, fmt.Errorf("Aether core exited before verification: %w", n.err)
			}
			return observedExit{}, errors.New("Aether core exited before verification")
		default:
		}
		checked, err := probe(ctx, mode, n.address)
		if err == nil {
			if n.advanceOnScanFailure && n.log.failedScan() {
				return observedExit{}, errors.New("native gateway scan failed during exit verification")
			}
			// A completed HTTPS exit check can race cancellation and a native
			// process exit. Both conditions must still be false at promotion.
			if ctx.Err() != nil {
				return observedExit{}, ctx.Err()
			}
			select {
			case <-n.done:
				if n.err != nil {
					return observedExit{}, fmt.Errorf("Aether core exited during verification: %w", n.err)
				}
				return observedExit{}, errors.New("Aether core exited during verification")
			default:
				return checked, nil
			}
		}
		lastErr = err
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
		case <-n.done:
		case <-readySignal:
		case <-failedSignal:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// tcpCarriedProfiles returns explicit local-carrier variants for methods that
// support TCP/H2. It never substitutes the carrier for direct UDP/H3 profiles.
func tcpCarriedProfiles(profiles []aether.Profile) []aether.Profile {
	var out []aether.Profile
	for _, p := range aether.WithLocalCarriers(profiles) {
		if p.LocalCarrier() {
			out = append(out, p)
		}
	}
	return out
}
