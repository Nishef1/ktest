package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/quickcheck"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

var nativeComparisonActive atomic.Bool
var nativeCompareMu sync.Mutex
var nativeCompareCancel context.CancelFunc
var nativeCompareStatus string
var nativeCompareStopping bool

func AetherNativeComparisonStatus() string {
	nativeCompareMu.Lock()
	defer nativeCompareMu.Unlock()
	return nativeCompareStatus
}

func setNativeCompareStatus(status string) {
	nativeCompareMu.Lock()
	if !nativeCompareStopping {
		nativeCompareStatus = status
	}
	nativeCompareMu.Unlock()
}

func CancelAetherNativeComparison() {
	nativeCompareMu.Lock()
	defer nativeCompareMu.Unlock()
	if nativeCompareCancel != nil {
		nativeCompareStopping = true
		nativeCompareStatus = "Stopping comparison…"
		nativeCompareCancel()
	}
}

func nativeComparisonCandidatesLimit(profiles []aether.Profile, limit int) []aether.Profile {
	var out, alternatives []aether.Profile
	seen := map[string]bool{}
	families := map[bool]bool{}
	for _, p := range profiles {
		if p.Method() != "masque-h2" || p.Has("--ech") || p.LocalCarrier() || (p.Has("--upstream") && p.ExitNode() == "") {
			continue
		}
		key := tlsshape.ActiveSummary(p) + strconv.FormatBool(p.Has("-6"))
		if seen[key] {
			continue
		}
		seen[key] = true
		if !families[p.Has("-6")] {
			out = append(out, p)
			families[p.Has("-6")] = true
		} else {
			alternatives = append(alternatives, p)
		}
	}
	out = append(out, alternatives...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func comparisonSNICandidatesLimit(profiles []aether.Profile, sni string, limit int) ([]aether.Profile, []string) {
	if sni == tlsshape.Auto || sni == "" {
		return nativeComparisonCandidatesLimit(profiles, limit), nil
	}
	names, err := tlsshape.ParseSNIs(sni)
	if err != nil {
		return nil, nil
	}
	base := nativeComparisonCandidatesLimit(profiles, limit)
	if len(base) == 0 {
		return nil, names
	}
	if len(names) == 1 {
		return base, nil
	}
	out := make([]aether.Profile, 0, min(limit, len(names)))
	for _, name := range names[:min(limit, len(names))] {
		p := base[0]
		args := make([]string, 0, len(p.Args))
		for i := 0; i < len(p.Args); i++ {
			flag, _, inline := strings.Cut(p.Args[i], "=")
			if flag == "--masque-sni" {
				if !inline {
					i++
				}
				continue
			}
			args = append(args, p.Args[i])
		}
		p.Args = append(args, "--masque-sni", name)
		out = append(out, p)
	}
	return out, names[len(out):]
}

func transportComparisonCandidates(profiles []aether.Profile, method string, limit int) []aether.Profile {
	var direct, protected, helpers, alternatives []aether.Profile
	seen := map[string]bool{}
	for _, p := range profiles {
		if p.Has("--ech") || p.LocalCarrier() || (p.Has("--upstream") && p.ExitNode() == "") {
			continue
		}
		if method == "auto" {
			switch p.Method() {
			case "masque-h2", "masque-h3", "wireguard":
			default:
				continue
			}
		} else if p.Method() != method {
			continue
		}
		key := p.Method() + "|" + p.ExitNode() + "|" + p.Value("--handshake-via")
		if method != "auto" && p.Has("-6") {
			key += "|6"
		}
		if seen[key] {
			alternatives = append(alternatives, p)
			continue
		}
		seen[key] = true
		if p.Has("--handshake-via") {
			helpers = append(helpers, p)
		} else if p.ExitNode() != "" {
			protected = append(protected, p)
		} else {
			direct = append(direct, p)
		}
	}
	var out []aether.Profile
	if method == "auto" {
		out = append(append(append(direct, protected...), helpers...), alternatives...)
	} else {
		for i := 0; i < max(len(direct), len(protected), len(helpers)); i++ {
			if i < len(direct) {
				out = append(out, direct[i])
			}
			if i < len(protected) {
				out = append(out, protected[i])
			}
			if i < len(helpers) {
				out = append(out, helpers[i])
			}
		}
		out = append(out, alternatives...)
	}
	return out[:min(limit, len(out))]
}

func comparisonLabel(p aether.Profile) string {
	if !aether.UsesMASQUE(p.Transport()) {
		if summary := tlsshape.ActiveSummary(p); summary != "" {
			return p.Label + " · " + summary
		}
		return p.Label
	}
	name := p.Value("--masque-sni")
	if name == "" {
		name = "core default"
	}
	return fmt.Sprintf("%s · SNI %s · %s", p.Label, name, tlsshape.ActiveSummary(p))
}

func includePreviousComparisonWinner(selected, eligible []aether.Profile, id string, limit int) []aether.Profile {
	for _, p := range eligible {
		if tlsshape.HistoryKey(measuredNativeProfile(p)) != id {
			continue
		}
		out := []aether.Profile{p}
		for _, candidate := range selected {
			if len(out) == limit {
				break
			}
			if tlsshape.HistoryKey(measuredNativeProfile(candidate)) != id {
				out = append(out, candidate)
			}
		}
		return out
	}
	return selected
}

type nativeComparisonSample struct {
	profile             aether.Profile
	successes, attempts int
	latency             time.Duration
	bytesPerSecond      float64
	uploadPerSecond     float64
	gateway             *nativeGatewayMemory
	ring                gatewayRing
}

func (s nativeComparisonSample) transferMeasured() bool {
	return s.successes > 0 && s.bytesPerSecond > 0 && s.uploadPerSecond > 0
}

func betterNativeSample(a, b nativeComparisonSample) bool {
	if a.transferMeasured() != b.transferMeasured() {
		return a.transferMeasured()
	}
	if a.successes != b.successes {
		return a.successes > b.successes
	}
	if a.attempts != b.attempts {
		return a.attempts < b.attempts
	}
	if a.transferMeasured() && b.transferMeasured() {
		aRate := min(a.bytesPerSecond, a.uploadPerSecond)
		bRate := min(b.bytesPerSecond, b.uploadPerSecond)
		if aRate != bRate {
			return aRate > bRate
		}
	}
	if a.latency > 0 && b.latency > 0 {
		if a.latency+40*time.Millisecond < b.latency && float64(a.latency) < 0.8*float64(b.latency) {
			return true
		}
		if b.latency+40*time.Millisecond < a.latency && float64(b.latency) < 0.8*float64(a.latency) {
			return false
		}
	}
	if a.bytesPerSecond > 0 && b.bytesPerSecond > 0 && a.bytesPerSecond != b.bytesPerSecond {
		return a.bytesPerSecond > b.bytesPerSecond
	}
	return a.latency < b.latency
}

type optimizedValues struct {
	SNI         string `json:"sni"`
	Fingerprint string `json:"fingerprint"`
	Fragment    string `json:"fragment"`
	Opener      string `json:"opener"`
	MTU         string `json:"mtu"`
}

type optimizedProtocol struct {
	Found     bool             `json:"found"`
	Report    string           `json:"report"`
	Route     string           `json:"route,omitempty"`
	Method    string           `json:"method,omitempty"`
	Settings  string           `json:"settings,omitempty"`
	Pinnable  bool             `json:"pinnable"`
	Requests  string           `json:"requests,omitempty"`
	LatencyMS int64            `json:"latencyMs,omitempty"`
	DownKiBs  int              `json:"downKiBs,omitempty"`
	UpKiBs    int              `json:"upKiBs,omitempty"`
	Values    *optimizedValues `json:"values,omitempty"`
}

func OptimizeAetherProtocol(nativeDir, privateDir, method string, deep bool) (string, error) {
	report, best, err := compareAetherNativeRoute(nativeDir, privateDir, method, deep)
	if err != nil {
		return "", err
	}
	result := optimizedProtocol{Report: report}
	if best != nil {
		values := optimizedValuesFor(best.profile)
		result.Found = true
		result.Route = best.profile.Label
		result.Method = best.profile.Method()
		result.Settings = tlsshape.ActiveSummary(best.profile)
		result.Pinnable = pinnableProfile(best.profile, values)
		result.Requests = fmt.Sprintf("%d/%d", best.successes, best.attempts)
		result.LatencyMS = best.latency.Milliseconds()
		result.DownKiBs = int(best.bytesPerSecond / 1024)
		result.UpKiBs = int(best.uploadPerSecond / 1024)
		result.Values = &values
	}
	encoded, err := json.Marshal(result)
	return string(encoded), err
}

func optimizedValuesFor(p aether.Profile) optimizedValues {
	values := optimizedValues{SNI: tlsshape.Auto, Fingerprint: tlsshape.Auto, Fragment: tlsshape.Auto, Opener: tlsshape.Auto, MTU: p.MTU}
	if name := p.Value("--masque-sni"); name != "" {
		values.SNI = name
	}
	if name, ok := tlsshape.FingerprintName(p.Value("--tls-ciphers")); ok {
		values.Fingerprint = name
	}
	if size, delay := p.Value("--fragment-size"), p.Value("--fragment-delay"); size != "" && delay != "" {
		values.Fragment = size + "/" + delay
	} else if p.Has("--no-fragment") {
		values.Fragment = "off"
	}
	if opener := p.Value("--opener"); opener != "" {
		values.Opener = opener
	}
	return values
}

func pinnableProfile(p aether.Profile, values optimizedValues) bool {
	if values == (optimizedValues{SNI: tlsshape.Auto, Fingerprint: tlsshape.Auto, Fragment: tlsshape.Auto, Opener: tlsshape.Auto}) {
		return false
	}
	if p.ExitNode() != "" || p.LocalCarrier() {
		return false
	}
	for _, flag := range []string{"--tls13-ciphers", "--handshake-via", "--nat64", "--upstream", "--ech"} {
		if p.Has(flag) {
			return false
		}
	}
	return !p.Has("--disable-grease") || values.Fingerprint != tlsshape.Auto
}

func comparisonFlag(p aether.Profile, flag, value string) aether.Profile {
	var args []string
	for i := 0; i < len(p.Args); i++ {
		name, _, inline := strings.Cut(p.Args[i], "=")
		if name == flag {
			if !inline && i+1 < len(p.Args) {
				i++
			}
			continue
		}
		args = append(args, p.Args[i])
	}
	p.Args = args
	if value != "" {
		p.Args = append(p.Args, flag, value)
	}
	return p
}

func comparisonBoolean(p aether.Profile, flag string) aether.Profile {
	var args []string
	for _, arg := range p.Args {
		if name, _, _ := strings.Cut(arg, "="); name != flag {
			args = append(args, arg)
		}
	}
	p.Args = args
	return p
}

func axisVariants(p aether.Profile, o tlsshape.Options, axis string) []aether.Profile {
	if p.Has("--ech") || p.Has("--upstream") || p.ChainFlag() != "" {
		return nil
	}
	var out []aether.Profile
	switch axis {
	case "sni":
		if !aether.UsesMASQUE(p.Method()) || o.Transport.Routes.AntiDPI == "off" || o.Transport.Routes.CustomTLS() {
			return nil
		}
		if !o.AutomaticShaping() && o.SNI == tlsshape.Auto {
			return []aether.Profile{p}
		}
		names := tlsshape.DiagnosticSNIs
		if o.SNI != tlsshape.Auto {
			names, _ = tlsshape.ParseSNIs(o.SNI)
		}
		for _, name := range names {
			out = append(out, comparisonFlag(p, "--masque-sni", name))
		}
	case "fingerprint":
		if !aether.UsesMASQUE(p.Method()) || o.Transport.Routes.AntiDPI == "off" || o.Transport.Routes.CustomTLS() {
			return nil
		}
		if o.Fingerprint != tlsshape.Auto || !o.AutomaticShaping() {
			return []aether.Profile{p}
		}
		if strings.HasSuffix(p.Transport(), "-h3") {
			q := comparisonBoolean(comparisonFlag(comparisonFlag(p, "--tls-ciphers", ""), "--tls13-ciphers", ""), "--disable-grease")
			withoutGrease := q
			withoutGrease.Args = append(append([]string(nil), q.Args...), "--disable-grease")
			const aes128 = "TLS_AES_128_GCM_SHA256"
			const aes256 = "TLS_AES_256_GCM_SHA384"
			const chacha = "TLS_CHACHA20_POLY1305_SHA256"
			out = append(out, q, withoutGrease)
			for _, suites := range []string{chacha + ":" + aes128 + ":" + aes256, aes256 + ":" + aes128 + ":" + chacha, aes128 + ":" + aes256 + ":" + chacha} {
				out = append(out, comparisonFlag(q, "--tls13-ciphers", suites))
			}
			break
		}
		for _, fp := range tlsshape.Fingerprints {
			q := comparisonBoolean(comparisonFlag(p, "--tls-ciphers", ""), "--disable-grease")
			q.Args = append(q.Args, fp.Args()...)
			out = append(out, q)
		}
	case "fragment":
		if !aether.UsesMASQUE(p.Method()) || !strings.HasSuffix(p.Transport(), "-h2") || o.Transport.Routes.AntiDPI == "off" || o.Transport.Routes.CustomTLS() {
			return nil
		}
		if o.Fragment != tlsshape.Auto || !o.AutomaticShaping() {
			return []aether.Profile{p}
		}
		q := comparisonBoolean(comparisonBoolean(comparisonFlag(comparisonFlag(p, "--fragment-size", ""), "--fragment-delay", ""), "--fragment"), "--no-fragment")
		out = append(out, q)
		for _, value := range tlsshape.FragmentCandidates {
			size, delay, err := tlsshape.ParseFragment(value)
			if err == nil {
				v := q
				v.Args = append(append([]string(nil), q.Args...), "--fragment", "--fragment-size", size.String(), "--fragment-delay", delay.String())
				out = append(out, v)
			}
		}
	case "opener":
		if !strings.HasSuffix(p.Transport(), "-h3") || !o.AutomaticShaping() || o.Transport.Opener != "" {
			return nil
		}
		for _, value := range []string{"", "off", "stun", "quic-v2"} {
			out = append(out, comparisonFlag(p, "--opener", value))
		}
	case "nat64":
		if !strings.HasPrefix(p.Method(), "gool-") || o.Transport.NAT64 != "" {
			return nil
		}
		for _, value := range []string{"", "NL", "GB", "FI", "US", "off"} {
			out = append(out, comparisonFlag(p, "--nat64", value))
		}
	case "mtu":
		if p.MTU == "" && (p.Method() == "masque-h2" || p.Method() == "gool-h2") {
			out = append(out, p)
			out = append(out, measuredMTUCandidates(p)...)
		}
	}
	return out
}

func compareAetherNativeRoute(nativeDir, privateDir, method string, deep bool) (string, *nativeComparisonSample, error) {
	switch method {
	case "auto", "masque-h2", "masque-h3", "wireguard", "gool-h2", "gool-h3", "mim-h2", "mim-h3", "wiw":
	default:
		return "", nil, errors.New("unsupported comparison transport")
	}
	if !calibrateMu.TryLock() {
		return "", nil, errors.New("another Aether measurement is running")
	}
	defer calibrateMu.Unlock()
	if !proxyStartMu.TryLock() {
		return "", nil, errors.New("finish the current startup before comparing")
	}
	if routeWorkActive() {
		proxyStartMu.Unlock()
		return "", nil, errors.New("disconnect before comparing Aether")
	}
	if cdnScanRunning() {
		proxyStartMu.Unlock()
		return "", nil, errors.New("stop the CDN scan before comparing")
	}
	budget, limit, attemptBudget := 2*time.Minute, 3, 35*time.Second
	if deep {
		budget, limit, attemptBudget = 8*time.Minute, 8, 50*time.Second
	}
	nested := strings.HasPrefix(method, "gool-") || strings.HasPrefix(method, "mim-") || method == "wiw"
	if nested {
		budget, limit, attemptBudget = 4*time.Minute, 2, 105*time.Second
		if deep {
			budget, limit, attemptBudget = 8*time.Minute, 4, 105*time.Second
		}
	}
	parent, cancel := context.WithCancel(context.Background())
	ctx, stopBudget := context.WithTimeout(parent, budget)
	defer stopBudget()
	nativeCompareMu.Lock()
	nativeCompareStatus = "Preparing verified candidates"
	nativeCompareStopping = false
	nativeCompareCancel = cancel
	nativeComparisonActive.Store(true)
	nativeCompareMu.Unlock()
	proxyStartMu.Unlock()
	defer func() {
		cancel()
		nativeCompareMu.Lock()
		nativeCompareCancel = nil
		nativeCompareStopping = false
		nativeCompareStatus = ""
		nativeComparisonActive.Store(false)
		nativeCompareMu.Unlock()
	}()
	o := nativeOptions{method: method, libraryDir: nativeDir, privateDir: privateDir, stateDir: filepath.Join(privateDir, "aether"), profileHelp: &nativeProfileHelp{}, identityChecks: make(map[string]error)}
	key := nativeTLSHistoryKey(o)
	if key == "" {
		return "", nil, errors.New("network identity is unavailable")
	}
	profiles, err := nativeAdaptiveCandidates(false, "", "", privateDir, method)
	if err != nil {
		return "", nil, err
	}
	var untested []string
	var ready []aether.Profile
	for _, p := range profiles {
		if aether.ReadyIdentity(p, o.stateDir) {
			ready = append(ready, p)
		}
	}
	manifest, manifestErr := aether.AndroidBundleManifest()
	measureMTU := deep && manifestErr == nil && tlsshape.SupportsModernCore(manifest.Version) &&
		(method == "masque-h2" || method == "gool-h2") &&
		currentAetherTLS().Transport.Routes.MTUForTransport(method) == ""
	scanLimit := limit
	if measureMTU {
		scanLimit -= 2
	}
	if currentAetherTLS().Transport.Routes.CustomTLS() {
		profiles = ready[:min(scanLimit, len(ready))]
	} else if method == "masque-h2" {
		profiles, untested = comparisonSNICandidatesLimit(ready, currentAetherTLS().SNI, scanLimit)
	} else {
		profiles = transportComparisonCandidates(ready, method, scanLimit)
	}
	if len(ready) == 0 {
		return "", nil, errors.New("Connect with this protocol once, then run Optimize. It needs the WARP registration that the first connection creates")
	}
	if len(profiles) == 0 {
		return "", nil, errors.New("no compatible candidates; check saved settings, set the tested option to Auto, and connect the selected transport once first")
	}
	if saved, ok := freshNativeHint(privateDir, nativeMeasuredKey(key, method)); ok {
		previous := restoreMeasuredAxisCandidate(ready, privateDir, key, method, currentAetherTLS())
		previous = restoreMeasuredSNICandidate(previous, privateDir, key, currentAetherTLS().SNI)
		previous = restoreMeasuredMTUCandidate(previous, privateDir, key, method, currentAetherTLS().SNI)
		profiles = includePreviousComparisonWinner(profiles, previous, saved.ID, scanLimit)
	}
	transferCandidates := len(profiles)
	if measureMTU {
		transferCandidates += 2
	}
	lines := []string{"Real tunnel comparison · " + method + " (only existing identities; HTTPS verification required).",
		fmt.Sprintf("Transfer sample: at most %d KiB per direction per candidate, 2 MiB total payload.", egresscheck.TransferSampleSize(deep, transferCandidates)/1024)}
	if len(untested) > 0 {
		lines = append(lines, "Not tested in this bounded run: "+strings.Join(untested, ", "))
	}
	var best nativeComparisonSample
	var bestBaseline nativeComparisonSample
	testingMTU := false
	for i := 0; i < len(profiles) || measureMTU; i++ {
		if i == len(profiles) {
			measureMTU = false
			if bestBaseline.successes == 0 || ctx.Err() != nil {
				break
			}
			variants := measuredMTUCandidates(bestBaseline.profile)
			if len(variants) == 0 {
				break
			}
			var pending []aether.Profile
			for _, variant := range variants {
				duplicate := false
				for _, tested := range profiles {
					if tlsshape.HistoryKey(measuredNativeProfile(tested)) == tlsshape.HistoryKey(measuredNativeProfile(variant)) {
						duplicate = true
						break
					}
				}
				if !duplicate {
					pending = append(pending, variant)
				}
			}
			if len(pending) == 0 {
				break
			}
			lines = append(lines, "Testing alternative tunnel MTUs on the strongest completed H2 baseline.")
			profiles = append(profiles, pending...)
			testingMTU = true
		}
		p := profiles[i]
		if ctx.Err() != nil {
			for _, remaining := range profiles[i:] {
				lines = append(lines, "NOT TESTED · "+comparisonLabel(remaining))
			}
			break
		}
		if nativeTLSHistoryKey(o) != key {
			return "", nil, errors.New("network or settings changed; comparison discarded")
		}
		setNativeCompareStatus(fmt.Sprintf("Setting %d of up to %d · %s", i+1, limit, comparisonLabel(p)))
		candidateBudget := attemptBudget
		if p.Has("--handshake-via") {
			candidateBudget = max(candidateBudget, 105*time.Second)
		}
		attempt, stop := context.WithTimeout(ctx, candidateBudget)
		candidate := o
		launch := p
		if !deep {
			launch = aether.QuickScanProfile(p)
		}
		candidate.profile = &launch
		candidate.diagnostic = true
		core, err := launchNative(attempt, "aether", candidate)
		if err != nil {
			stop()
			lines = append(lines, "FAILED · "+comparisonLabel(p)+": startup failed: "+err.Error())
			continue
		}
		stopOnCancel := context.AfterFunc(ctx, core.cancel)
		checked, err := waitNative(attempt, "aether", core)
		stop()
		if err != nil {
			stopOnCancel()
			core.stop()
			verdict := "FAILED"
			if errors.Is(err, context.DeadlineExceeded) {
				verdict = "NOT TESTED (deadline)"
			}
			lines = append(lines, verdict+" · "+comparisonLabel(p)+": HTTPS exit not verified: "+err.Error())
			continue
		}
		if ctx.Err() != nil {
			stopOnCancel()
			core.stop()
			break
		}
		setNativeCompareStatus(fmt.Sprintf("Setting %d of up to %d · opening sites and measuring speed", i+1, limit))
		sample := nativeComparisonSample{profile: p}
		_, portText, _ := net.SplitHostPort(core.address)
		port, _ := strconv.Atoi(portText)
		var timings []time.Duration
		results := quickcheck.Run(ctx, port, 5*time.Second)
		checkedFully := ctx.Err() == nil
		for _, result := range results {
			if !result.Skipped {
				sample.attempts++
			}
			if result.Success {
				sample.successes++
				timings = append(timings, result.Took)
			}
		}
		if len(timings) > 0 {
			sort.Slice(timings, func(i, j int) bool { return timings[i] < timings[j] })
			sample.latency = timings[len(timings)/2]
			sample.bytesPerSecond, sample.uploadPerSecond = egresscheck.SampleTransferBudget(ctx, core.address, deep, transferCandidates)
		}
		stopOnCancel()
		select {
		case <-core.done:
			core.stop()
			lines = append(lines, "FAILED · "+comparisonLabel(p)+": core stopped during sampling")
			continue
		default:
		}
		core.stop()
		if core.gatewayMemory != nil {
			if ring, ok := core.gatewayMemory.readLive(); ok {
				sample.gateway, sample.ring = core.gatewayMemory, ring
			}
		}
		if !checkedFully {
			lines = append(lines, "NOT TESTED · "+comparisonLabel(p)+" (sampling incomplete)")
			continue
		}
		verdict := "LIMITED"
		if sample.transferMeasured() {
			verdict = "TRANSFER SAMPLED"
		} else if sample.successes > 0 {
			verdict = "HTTPS ONLY"
		}
		lines = append(lines, fmt.Sprintf("%s · %s: exit %s · %d/%d requests · HTTPS median %d ms · down %.0f / up %.0f KiB/s (0 = unmeasured)", verdict, comparisonLabel(p), checked.Region, sample.successes, sample.attempts, sample.latency.Milliseconds(), sample.bytesPerSecond/1024, sample.uploadPerSecond/1024))
		if !testingMTU && p.MTU == "" && sample.transferMeasured() &&
			(bestBaseline.successes == 0 || betterNativeSample(sample, bestBaseline)) {
			bestBaseline = sample
		}
		better := best.successes == 0 || betterNativeSample(sample, best)
		if testingMTU && sample.transferMeasured() && best.transferMeasured() && sample.successes == best.successes && sample.attempts == best.attempts {
			better = min(sample.bytesPerSecond, sample.uploadPerSecond) >= 1.15*min(best.bytesPerSecond, best.uploadPerSecond)
		}
		if sample.successes > 0 && better {
			best = sample
		}
	}
	if nativeTLSHistoryKey(o) != key {
		return strings.Join(lines, "\n") + "\nNetwork or settings changed; no winner saved.", nil, nil
	}
	if parent.Err() != nil {
		lines = append(lines, "Stopped early; only completed checks qualify.")
	} else if ctx.Err() != nil {
		lines = append(lines, "Time budget reached; only completed checks qualify.")
	}
	if best.successes == 0 {
		return strings.Join(lines, "\n") + "\nNo candidate completed an HTTPS check; previous winner kept.", nil, nil
	}
	nativeCompareMu.Lock()
	nativeCompareStatus = "Saving measured route"
	err = saveNativeTLSHistory(privateDir, nativeMeasuredKey(key, best.profile.Method()), measuredNativeProfile(best.profile))
	if err == nil && best.gateway != nil {
		best.gateway.saveRing(best.ring)
	}
	if err == nil && method == "auto" {
		err = saveNativeTLSHistory(privateDir, nativeMeasuredKey(key, method), measuredNativeProfile(best.profile))
	}
	nativeCompareMu.Unlock()
	if err != nil {
		return "", nil, fmt.Errorf("native comparison winner could not be saved: %w", err)
	}
	return strings.Join(lines, "\n") + "\nSaved sampled winner for " + method + ": " + comparisonLabel(best.profile) + ". Revalidation required on connection.", &best, nil
}
