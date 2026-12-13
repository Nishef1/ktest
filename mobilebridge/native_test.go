package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/coreprocess"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

func TestNativeStatePathResolvesAndroidPrivateDirectory(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "aether")
	if got := nativePrivateDir(state); got != root {
		t.Fatalf("native private dir = %q, want %q", got, root)
	}
	if got := nativePrivateDir(filepath.Join(root, "custom-state")); got != "" {
		t.Fatalf("unknown state layout must not guess a calibration directory: %q", got)
	}
	if got := nativePrivateDir("aether"); got != "" {
		t.Fatalf("relative state path must not guess a calibration directory: %q", got)
	}
}

func TestNativeProfilesConsumeSavedTLSCalibration(t *testing.T) {
	privateDir := t.TempDir()
	routeNetworkMu.Lock()
	oldNetwork := routeNetworkToken
	routeNetworkToken = ""
	routeNetworkMu.Unlock()
	t.Cleanup(func() {
		routeNetworkMu.Lock()
		routeNetworkToken = oldNetwork
		routeNetworkMu.Unlock()
	})
	if err := SetRouteNetworkToken("test-network-calibration"); err != nil {
		t.Fatal(err)
	}
	aetherTLSMu.Lock()
	oldOptions := aetherTLSOpts
	autoOptions, err := tlsshape.ParseOptions("auto", "auto", "auto")
	if err != nil {
		aetherTLSMu.Unlock()
		t.Fatal(err)
	}
	aetherTLSOpts = autoOptions
	aetherTLSMu.Unlock()
	t.Cleanup(func() {
		aetherTLSMu.Lock()
		aetherTLSOpts = oldOptions
		aetherTLSMu.Unlock()
	})
	result := tlsshape.Result{
		Options: autoOptions.Key(), Checked: time.Now().UTC(),
		SNI: "speed.cloudflare.com", AltFingerprint: "go", Fragment: "10-20/0-1",
		Trials: []tlsshape.Trial{{
			Shape:    tlsshape.Shape{SNI: "speed.cloudflare.com", Fingerprint: "go", Fragment: "10-20/0-1"},
			Attempts: 1, OK: 1,
		}},
	}
	if err := tlsshape.Save(tlsCalibrationPath(privateDir), tlsNetworkKey(), result); err != nil {
		t.Fatal(err)
	}
	profiles, err := nativeAutoCandidatesWithECHAndPrivateDir(false, "", "", privateDir)
	if err != nil {
		t.Fatal(err)
	}
	var measuredTwin bool
	for _, p := range profiles {
		if strings.Contains(p.Label, "F&F go") &&
			strings.Split(p.Value("--masque-sni"), ",")[0] == "speed.cloudflare.com" &&
			p.Value("--fragment-size") == "10-20" &&
			p.Value("--fragment-delay") == "0-1" {
			measuredTwin = true
			break
		}
	}
	if !measuredTwin {
		t.Fatalf("native Auto ignored the saved SNI/fingerprint/fragment result: %+v", profiles)
	}
	explicit, err := nativeProfileWithPrivateDir("aether", "masque-h2", false, privateDir)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.Value("--masque-sni") != "speed.cloudflare.com" {
		t.Fatalf("explicit native method ignored saved calibration: %+v", explicit)
	}
}

func TestAndroidAutoGivesIPv4IPv6AndIndependentTransportsAQuickPassBeforeFullScans(t *testing.T) {
	profiles, err := nativeAutoCandidatesWithECH(false, "ECH", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	attempts := nativeAutoAttemptProfiles(profiles)
	const quickCount = 5 // H2 IPv4/IPv6, H3 IPv4, WireGuard IPv4/IPv6.
	if len(attempts) != len(profiles)+quickCount {
		t.Fatalf("quick pass lost candidates: %d attempts / %d profiles", len(attempts), len(profiles))
	}
	seen := map[string]bool{}
	for _, p := range attempts[:quickCount] {
		key := p.Method()
		if p.Has("-6") {
			key += "/ipv6"
		}
		if p.Value("--scan") != "turbo" || seen[key] {
			t.Fatalf("independent IPv4/IPv6 transports delayed by repeated/full scan: %v", attempts[:quickCount])
		}
		seen[key] = true
	}
	for _, want := range []string{"masque-h2", "masque-h2/ipv6", "masque-h3", "wireguard", "wireguard/ipv6"} {
		if !seen[want] {
			t.Fatalf("quick pass omitted %s: %v", want, seen)
		}
	}
	for i, p := range profiles {
		if attempts[i+quickCount].ID() != p.ID() {
			t.Fatal("full-scan recovery changed or dropped a profile")
		}
	}
}

func TestAndroidExplicitAetherMethodScansOnlyItsIPv4IPv6Variants(t *testing.T) {
	profiles, err := nativeAutoCandidatesWithECH(false, "ECH", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := nativeProfilesForSelection(profiles, "wireguard", false)
	if err != nil {
		t.Fatal(err)
	}
	hasIPv6 := false
	for _, p := range selected {
		if p.Method() != "wireguard" {
			t.Fatalf("explicit WireGuard selection crossed transports: %+v", p)
		}
		hasIPv6 = hasIPv6 || p.Has("-6")
	}
	if len(selected) < 2 || !hasIPv6 {
		t.Fatalf("explicit WireGuard must retain IPv4 and IPv6 variants: %+v", selected)
	}

	carrierProfiles, err := nativeAutoCandidates(true)
	if err != nil {
		t.Fatal(err)
	}
	carriedH2, err := nativeProfilesForSelection(carrierProfiles, "masque-h2", true)
	if err != nil {
		t.Fatal(err)
	}
	hasCarriedIPv6 := false
	for _, p := range carriedH2 {
		if p.Method() != "masque-h2" {
			t.Fatalf("explicit H2 through Fast selected a different transport: %+v", p)
		}
		hasCarriedIPv6 = hasCarriedIPv6 || p.Has("-6")
	}
	if !hasCarriedIPv6 {
		t.Fatalf("explicit H2 through Fast lost its IPv6 carrier variant: %+v", carriedH2)
	}
	wireguard, err := nativeProfilesForSelection(carrierProfiles, "wireguard", true)
	if err != nil || len(wireguard) == 0 {
		t.Fatalf("optional Fast toggle removed direct WireGuard: %v, %v", wireguard, err)
	}
	for _, p := range wireguard {
		if p.Method() != "wireguard" || p.LocalCarrier() {
			t.Fatalf("UDP method was forced through TCP carrier: %+v", p)
		}
	}
}

func TestAndroidAutoAdvancesAfterNativeScanFailureWithoutPromotingExit(t *testing.T) {
	log := newStageLog()
	log.Write([]byte("[2026-10-20T22:00:00Z WARN aether] no usable MASQUE gateway found: rescanning shortly\n"))
	n := &nativeCore{done: make(chan struct{}), log: log, advanceOnScanFailure: true}
	got, err := waitNativeWithProbe(context.Background(), "aether", n, func(context.Context, string, string) (observedExit, error) {
		t.Fatal("completed failed scan must yield before further exit probes")
		return observedExit{}, nil
	})
	if err == nil || got.IP != "" || !strings.Contains(err.Error(), "native gateway scan") {
		t.Fatalf("failed native scan became ready or lost its reason: %+v %v", got, err)
	}
	// Forced methods retain native retries. The scan signal is only a hint
	// for automatic scheduling, never an unconditional process failure.
	n.advanceOnScanFailure = false
	_, err = waitNativeWithProbe(context.Background(), "aether", n, func(context.Context, string, string) (observedExit, error) {
		return observedExit{IP: "1.1.1.1", Region: "IR"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAndroidAutoOnlyFinalScanFailurePreventsPromotion(t *testing.T) {
	for _, final := range []bool{false, true} {
		log := newStageLog()
		n := &nativeCore{done: make(chan struct{}), log: log, advanceOnScanFailure: true}
		got, err := waitNativeWithProbe(context.Background(), "aether", n, func(context.Context, string, string) (observedExit, error) {
			log.Write([]byte("[2026-10-20T22:00:00Z WARN aether::prober] scan deadline reached with no gateway\n"))
			if final {
				log.Write([]byte("[2026-10-20T22:00:00Z WARN aether] no usable MASQUE gateway found: rescanning shortly\n"))
			}
			return observedExit{IP: "1.1.1.1", Region: "IR"}, nil
		})
		if final && (err == nil || got.IP != "") {
			t.Fatalf("a final failed scan raced past promotion: %+v %v", got, err)
		}
		if !final && (err != nil || got.IP == "") {
			t.Fatalf("a low-level timeout stopped native fallback: %+v %v", got, err)
		}
	}
}

func TestNativeStartupCannotSubstituteAnotherModeOrMissingBundle(t *testing.T) {
	StopProxy()
	defer StopProxy()
	for _, mode := range []string{"balanced", "windscribe", "windscribe-aether", "unknown", "aether", "tor", "psiphon"} {
		if _, err := StartNativeProxy(mode, "auto", t.TempDir(), t.TempDir()); err == nil {
			t.Fatalf("native mode %s started without its verified bundle", mode)
		}
		var report proxyReport
		if err := json.Unmarshal([]byte(ProxyStatus()), &report); err != nil || report.Running {
			t.Fatalf("invalid native setup published a connection: %+v (%v)", report, err)
		}
		if coreprocess.Count() != 0 {
			t.Fatal("invalid native setup left a child process")
		}
	}
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatalf("failed native setup prevented ordinary reconnect: %v", err)
	}
}

func TestNativeProfileSelectionPreservesTransportIsolation(t *testing.T) {
	for _, method := range []string{"auto", "psiphon", "psiphon-cdn"} {
		p, err := nativeProfile("psiphon", method, false)
		if err != nil || !p.Psiphon() && p.ChainFlag() != "--psiphon" {
			t.Fatalf("Psiphon acquired a non-Psiphon backend: %+v %v", p, err)
		}
	}
	if _, err := nativeProfile("psiphon", "masque-h2", false); err == nil {
		t.Fatal("Psiphon selected a WARP route")
	}
	if _, err := nativeProfile("tor", "wireguard", false); err == nil {
		t.Fatal("Tor selected a WireGuard route")
	}
	p, err := nativeProfile("tor", "auto", false)
	if err != nil || !p.Has("--tor-only") || p.Has("--tor") {
		t.Fatalf("Tor-only policy unexpectedly gained a WARP hop: %+v %v", p, err)
	}
}

func TestNativeWaitHonorsCancelAndDoesNotAdvertiseAnExitedCore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitNative(ctx, "aether", &nativeCore{done: make(chan struct{})}); err == nil {
		t.Fatal("canceled native startup became ready")
	}
	done := make(chan struct{})
	close(done)
	if _, err := waitNative(context.Background(), "tor", &nativeCore{done: done}); err == nil {
		t.Fatal("an exited native core became ready")
	}
}

func TestNativeVerificationRejectsCoreExitDuringSuccessfulProbe(t *testing.T) {
	for _, mode := range []string{"aether", "tor", "psiphon"} {
		t.Run(mode, func(t *testing.T) {
			done := make(chan struct{})
			core := &nativeCore{address: "127.0.0.1:12345", done: done}
			calls := 0
			got, err := waitNativeWithProbe(context.Background(), mode, core, func(_ context.Context, selectedMode, address string) (observedExit, error) {
				calls++
				if selectedMode != mode || address != core.address {
					t.Fatal("unexpected native probe arguments")
				}
				close(done)
				return observedExit{IP: "203.0.113.10", Region: "DE"}, nil
			})
			if err == nil || got.IP != "" || calls != 1 {
				t.Fatalf("exited native process was promoted after probe: %+v, %v, calls=%d", got, err, calls)
			}
		})
	}
}

func TestNativeVerificationRejectsCancellationDuringSuccessfulProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	core := &nativeCore{address: "127.0.0.1:12345", done: make(chan struct{})}
	got, err := waitNativeWithProbe(ctx, "aether", core, func(context.Context, string, string) (observedExit, error) {
		cancel()
		return observedExit{IP: "203.0.113.10"}, nil
	})
	if err == nil || got.IP != "" {
		t.Fatalf("canceled native startup was promoted: %+v, %v", got, err)
	}
}

func TestNativeVerificationPromotesHealthyProcess(t *testing.T) {
	core := &nativeCore{address: "127.0.0.1:12345", done: make(chan struct{})}
	got, err := waitNativeWithProbe(context.Background(), "psiphon", core, func(context.Context, string, string) (observedExit, error) {
		return observedExit{IP: "203.0.113.10", Region: "DE"}, nil
	})
	if err != nil || got.IP != "203.0.113.10" {
		t.Fatalf("healthy verified core was rejected: %+v, %v", got, err)
	}
}

func TestAetherThroughFastOnlyUsesTCPMethods(t *testing.T) {
	p, err := nativeProfile("aether", "auto", true)
	if err != nil || !p.Has("--h2") || !p.LocalCarrier() || p.Has("--wg") || p.Psiphon() {
		t.Fatalf("automatic Fast-carried profile is not an owned H2 carrier variant: %v %v", p.Args, err)
	}
	for _, method := range []string{"masque-h2", "gool-h2", "mim-h2"} {
		profile, err := nativeProfile("aether", method, true)
		if err != nil || !profile.LocalCarrier() {
			t.Fatalf("%s should have an explicit local-carrier profile: %+v %v", method, profile, err)
		}
	}
	for _, method := range []string{"masque-h3", "wireguard", "psiphon", "psiphon-cdn"} {
		if _, err := nativeProfile("aether", method, true); err == nil {
			t.Fatalf("%s needs UDP or its own helper and must be refused through Fast", method)
		}
	}
}

func TestAndroidAutoTriesIndependentWarpTransportsOnly(t *testing.T) {
	direct, err := nativeAutoCandidates(false)
	if err != nil || len(direct) < 3 {
		t.Fatalf("Auto lost independent H2, H3 and WireGuard methods: %v, %v", direct, err)
	}
	seen := map[string]bool{}
	for _, profile := range direct {
		if profile.Psiphon() || profile.Has("--tor-only") {
			t.Fatalf("strict Aether Auto unexpectedly switched to another backend: %v", profile.Args)
		}
		seen[profile.Method()] = true
	}
	for _, method := range []string{"masque-h2", "masque-h3", "wireguard"} {
		if !seen[method] {
			t.Fatalf("Aether Auto omitted independent %s route", method)
		}
	}
	carried, err := nativeAutoCandidates(true)
	if err != nil || len(carried) == 0 {
		t.Fatalf("Auto over Fast lost TCP candidates: %v", err)
	}
	var directH3, directWG, carriedH2 bool
	for _, profile := range carried {
		if profile.Psiphon() || profile.Has("--tor-only") {
			t.Fatalf("Aether Auto crossed into a different backend: %v", profile.Args)
		}
		if profile.LocalCarrier() {
			if profile.Method() != "masque-h2" && profile.Method() != "gool-h2" && profile.Method() != "mim-h2" {
				t.Fatalf("local carrier was attached to unsupported method %s", profile.Method())
			}
			carriedH2 = true
			continue
		}
		if profile.Method() == "masque-h3" || profile.Method() == "wireguard" {
			if profile.OwnedUpstream() {
				t.Fatalf("direct UDP method was accidentally given a TCP carrier: %v", profile.Args)
			}
			if profile.Method() == "masque-h3" {
				directH3 = true
			}
			if profile.Method() == "wireguard" {
				directWG = true
			}
		}
	}
	if !carriedH2 || !directH3 || !directWG {
		t.Fatalf("Auto must keep direct UDP methods and add compatible H2 carrier variants: carrier=%v h3=%v wg=%v", carriedH2, directH3, directWG)
	}
}

func TestAndroidAutoCarrierQuickPassKeepsDirectAndCarriedIPv4IPv6RoutesSeparate(t *testing.T) {
	profiles, err := nativeAutoCandidates(true)
	if err != nil {
		t.Fatal(err)
	}
	attempts := nativeAutoAttemptProfiles(profiles)
	const quickCount = 7
	if len(attempts) < quickCount {
		t.Fatalf("carrier Auto did not produce a complete quick pass: %v", attempts)
	}
	var directH2, directH2v6, directH3, directWG, directWGv6, carriedH2, carriedH2v6 bool
	for _, profile := range attempts[:quickCount] {
		if profile.Value("--scan") != "turbo" {
			t.Fatalf("full scan was scheduled before IPv4/IPv6 quick attempts: %v", attempts[:quickCount])
		}
		switch {
		case profile.LocalCarrier() && profile.Method() == "masque-h2" && profile.Has("-6"):
			carriedH2v6 = true
		case profile.LocalCarrier() && profile.Method() == "masque-h2":
			carriedH2 = true
		case !profile.LocalCarrier() && profile.Method() == "masque-h2" && profile.Has("-6"):
			directH2v6 = true
		case !profile.LocalCarrier() && profile.Method() == "masque-h2":
			directH2 = true
		case !profile.LocalCarrier() && profile.Method() == "masque-h3":
			directH3 = true
		case !profile.LocalCarrier() && profile.Method() == "wireguard" && profile.Has("-6"):
			directWGv6 = true
		case !profile.LocalCarrier() && profile.Method() == "wireguard":
			directWG = true
		}
	}
	if !directH2 || !directH2v6 || !directH3 || !directWG || !directWGv6 || !carriedH2 || !carriedH2v6 {
		t.Fatalf("quick pass lost an IPv4/IPv6 or carrier route: H2=%v H2v6=%v H3=%v WG=%v WGv6=%v carrierH2=%v carrierH2v6=%v",
			directH2, directH2v6, directH3, directWG, directWGv6, carriedH2, carriedH2v6)
	}
}

func TestAndroidAutoECHProfilesKeepDirectFallbackAndTransportIsolation(t *testing.T) {
	withECH, err := nativeAutoCandidatesWithECH(false, "valid-config", "162.159.197.1")
	if err != nil {
		t.Fatal(err)
	}
	var ech, fallback int
	for _, p := range withECH {
		if p.Psiphon() || p.Has("--tor-only") {
			t.Fatalf("ECH method discovery crossed Aether's exit-only boundary: %v", p.Args)
		}
		if p.Has("--ech") {
			ech++
			if p.Value("--ech") == "auto" {
				// Aether 2.3.1 can fetch the ECH configuration itself,
				// independent of our optional three-second lookup.
				if p.Has("--api-address") {
					t.Fatalf("core-managed ECH must not accidentally pin an API address: %v", p.Args)
				}
			} else if p.Value("--api-address") != "162.159.197.1" {
				t.Fatalf("pinned ECH profile omitted its API endpoint: %v", p.Args)
			}
		} else {
			fallback++
		}
	}
	if ech == 0 || fallback == 0 {
		t.Fatalf("ECH-only catalog has no connection fallback: ECH=%d direct=%d", ech, fallback)
	}
	firstFamilies := map[string]bool{}
	for _, p := range withECH[:min(5, len(withECH))] {
		key := p.Method()
		if p.Has("-6") {
			key += "/ipv6"
		}
		if p.Has("--ech") || firstFamilies[key] {
			t.Fatalf("Android Auto spent its first startup attempts on duplicate/ECH variants: %v", p.Args)
		}
		firstFamilies[key] = true
	}
	for _, family := range []string{"masque-h2", "masque-h2/ipv6", "masque-h3", "wireguard", "wireguard/ipv6"} {
		if !firstFamilies[family] {
			t.Fatalf("independent IPv4/IPv6 candidate %s is starved behind slow variants", family)
		}
	}
	carried, err := nativeAutoCandidatesWithECH(true, "valid-config", "162.159.197.1")
	if err != nil {
		t.Fatal(err)
	}
	var h2Carrier, h3Direct, wgDirect bool
	for _, p := range carried {
		if p.Psiphon() || p.Has("--tor-only") {
			t.Fatalf("Aether Auto crossed into a different backend: %v", p.Args)
		}
		if p.LocalCarrier() {
			if p.Method() != "masque-h2" && p.Method() != "gool-h2" && p.Method() != "mim-h2" {
				t.Fatalf("local carrier was given unsupported method %s", p.Method())
			}
			h2Carrier = true
			continue
		}
		if p.Method() == "masque-h3" {
			h3Direct = !p.OwnedUpstream()
		}
		if p.Method() == "wireguard" {
			wgDirect = !p.OwnedUpstream()
		}
	}
	if !h2Carrier || !h3Direct || !wgDirect {
		t.Fatalf("Auto must retain direct UDP/H3 and WireGuard and add H2 carrier variants: H2=%v H3=%v WG=%v", h2Carrier, h3Direct, wgDirect)
	}
}

func TestNativeVerificationWakesOnReadyMilestone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	log := newStageLog()
	core := &nativeCore{done: make(chan struct{}), log: log}
	calls := 0
	got, err := waitNativeWithProbe(ctx, "psiphon", core, func(context.Context, string, string) (observedExit, error) {
		calls++
		if calls == 1 {
			_, _ = log.Write([]byte("[2026-10-20T22:00:00Z INFO aether] psiphon is ready; verifying exit\n"))
			return observedExit{}, errors.New("not ready yet")
		}
		return observedExit{IP: "203.0.113.10", Region: "DE"}, nil
	})
	if err != nil || calls != 2 || got.IP == "" {
		t.Fatalf("readiness event did not wake verified retry: %+v, %v, %d calls", got, err, calls)
	}
}

func TestNativeSelectionOnlyDiscoversECHForCompatibleMethods(t *testing.T) {
	for _, method := range []string{"", "auto", "masque-h2", "masque-h3", "gool-h2", "mim-h2"} {
		if !nativeSelectionUsesECH(method) {
			t.Fatalf("compatible method lost ECH fallback: %s", method)
		}
	}
	for _, method := range []string{"wireguard", "gool-classic", "psiphon", "tor"} {
		if nativeSelectionUsesECH(method) {
			t.Fatalf("unrelated method performs ECH discovery: %s", method)
		}
	}
}

func TestNativeSessionCapabilityCacheStillValidatesEachProfile(t *testing.T) {
	cache := &nativeProfileHelp{binary: "verified-core", help: "  --masque\n  --h2\n"}
	valid := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	invalid := aether.Profile{Label: "unknown", Args: []string{"--unknown"}}
	got, err := inspectNativeProfiles(context.Background(), cache, "verified-core", []aether.Profile{valid, invalid})
	if err != nil || len(got) != 1 || got[0].Label != valid.Label {
		t.Fatalf("cached capabilities bypassed profile validation: %+v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := inspectNativeProfiles(ctx, cache, "verified-core", []aether.Profile{valid}); err == nil {
		t.Fatal("cached capabilities ignored cancellation")
	}
}

func TestAetherFastEligibility(t *testing.T) {
	for _, method := range []string{"", "auto", "masque-h2", "gool-h2", "mim-h2"} {
		if !aetherFastEligible(method, "auto") || aetherFastEligible(method, "off") || aetherFastEligible(method, "8-16/2-10") {
			t.Fatalf("incorrect carrier policy for %q", method)
		}
	}
	for _, method := range []string{"masque-h3", "gool-h3", "mim-h3", "wireguard", "wiw"} {
		if aetherFastEligible(method, "auto") {
			t.Fatalf("TCP carrier enabled for %q", method)
		}
	}
}

func TestNativeSNIRecoveryPreservesManualSingleAndTransport(t *testing.T) {
	for _, method := range []string{"auto", "masque-h2", "gool-h2", "mim-h2"} {
		for _, sni := range []string{"auto", "first.example.com,second.example.com"} {
			opts, _ := tlsshape.ParseOptions("auto", sni, "auto")
			if !nativeSNIRecoveryEligible(method, opts) {
				t.Fatal(method, sni)
			}
		}
		opts, _ := tlsshape.ParseOptions("auto", "fixed.example.com", "auto")
		if nativeSNIRecoveryEligible(method, opts) {
			t.Fatal("fixed SNI must remain fixed")
		}
		if !nativeTLSCalibrationEligible(method, opts) {
			t.Fatal("automatic fingerprint and fragment must still be measured for fixed SNI")
		}
		fixed, _ := tlsshape.ParseOptions("chrome", "fixed.example.com", "off")
		if nativeTLSCalibrationEligible(method, fixed) {
			t.Fatal("fully fixed settings must not trigger calibration")
		}
	}
	opts, _ := tlsshape.ParseOptions("auto", "auto", "auto")
	if nativeSNIRecoveryEligible("wireguard", opts) || nativeSNIRecoveryEligible("masque-h3", opts) {
		t.Fatal("TCP calibration must not delay unrelated methods")
	}
}

func TestMergeNativeAttemptsKeepsNewSNIEvenWithSameProfileID(t *testing.T) {
	a := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--masque-sni", "a.example.com"}}
	b := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--masque-sni", "b.example.com"}}
	c := aether.Profile{Label: "WG", Args: []string{"--wg"}}
	got := mergeNativeAttempts([]aether.Profile{a, c}, 1, []aether.Profile{a, b, c})
	if len(got) != 3 || got[1].Value("--masque-sni") != "b.example.com" || got[2].Method() != "wireguard" {
		t.Fatalf("unexpected recovery order: %+v", got)
	}
}

func TestOptionalCarrierInterleavesDirectFallback(t *testing.T) {
	direct := aether.Profile{Label: "direct", Args: []string{"--masque", "--h2"}}
	second := aether.Profile{Label: "direct-v6", Args: []string{"--masque", "--h2", "-6"}}
	profiles := aether.WithLocalCarriers([]aether.Profile{direct, second})
	got, err := nativeProfilesForSelection(profiles, "masque-h2", true)
	if err != nil || len(got) != 4 || !got[0].LocalCarrier() || got[1].LocalCarrier() {
		t.Fatalf("direct fallback starved by carrier variants: %+v %v", got, err)
	}
}
