package mobilebridge

import (
	"context"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

func TestNativeComparisonPrioritizesApplicationSuccess(t *testing.T) {
	stable := nativeComparisonSample{successes: 8, attempts: 8, latency: time.Second, bytesPerSecond: 1024}
	fast := nativeComparisonSample{successes: 7, attempts: 8, latency: time.Millisecond, bytesPerSecond: 1 << 20}
	if !betterNativeSample(stable, fast) || betterNativeSample(fast, stable) {
		t.Fatal("throughput overrides actual successful requests")
	}
	fast.successes = 8
	if !betterNativeSample(fast, stable) {
		t.Fatal("equal-success measured throughput not considered")
	}
}

func TestNativeComparisonRequiresBothTransferDirections(t *testing.T) {
	httpsOnly := nativeComparisonSample{successes: 8, attempts: 8, latency: time.Millisecond, bytesPerSecond: 1 << 20}
	complete := nativeComparisonSample{successes: 8, attempts: 8, latency: 200 * time.Millisecond, bytesPerSecond: 128 << 10, uploadPerSecond: 64 << 10}
	if httpsOnly.transferMeasured() || !complete.transferMeasured() {
		t.Fatal("incomplete transfer treated as measured")
	}
	if !betterNativeSample(complete, httpsOnly) || betterNativeSample(httpsOnly, complete) {
		t.Fatal("incomplete transfer outranks a bidirectional sample")
	}
	fasterDownload := complete
	fasterDownload.bytesPerSecond = 1 << 20
	fasterDownload.uploadPerSecond = 1024
	fasterDownload.latency = time.Millisecond
	if !betterNativeSample(complete, fasterDownload) || betterNativeSample(fasterDownload, complete) {
		t.Fatal("download and latency hid an upload bottleneck")
	}
	noHTTPS := complete
	noHTTPS.successes = 0
	if noHTTPS.transferMeasured() {
		t.Fatal("transfer without successful application requests qualified")
	}
}

func TestNativeComparisonCandidatesAreBoundedAndDiverse(t *testing.T) {
	profiles := []aether.Profile{
		{Label: "v4", Args: []string{"--masque", "--h2"}},
		{Label: "v4 duplicate", Args: []string{"--masque", "--h2"}},
		{Label: "v4 alt", Args: []string{"--masque", "--h2", "--fragment"}},
		{Label: "v6", Args: []string{"--masque", "--h2", "-6"}},
		{Label: "h3", Args: []string{"--masque", "--h3"}},
		{Label: "ech", Args: []string{"--masque", "--h2", "--ech", "auto"}},
	}
	got := nativeComparisonCandidates(profiles)
	if len(got) != 3 || got[0].Label != "v4" || got[1].Label != "v6" || got[2].Label != "v4 alt" {
		t.Fatalf("unexpected native comparison inventory: %v", got)
	}
}

func TestManualSNIsAreComparedIndependently(t *testing.T) {
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--masque-sni", "example.com,example.org"}}
	got, untested := comparisonSNICandidates([]aether.Profile{p}, "microsoft.com,chatgpt.com,example.org,example.net")
	if len(got) != 3 || len(untested) != 1 || untested[0] != "example.net" {
		t.Fatalf("unexpected comparison inventory: %+v / %+v", got, untested)
	}
	for i, name := range []string{"microsoft.com", "chatgpt.com", "example.org"} {
		if got[i].Value("--masque-sni") != name {
			t.Fatal("comparison did not pin", name)
		}
	}
	if p.Value("--masque-sni") != "example.com,example.org" {
		t.Fatal("comparison mutated original profile")
	}
}

func TestDeepSNIComparisonRestoresOnlyCompatibleWinner(t *testing.T) {
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--masque-sni", "a.example,b.example,c.example,d.example"}}
	names := p.Value("--masque-sni")
	candidates, untested := comparisonSNICandidatesLimit([]aether.Profile{p}, names, 8)
	if len(candidates) != 4 || len(untested) != 0 {
		t.Fatalf("deep comparison: %v, %v", candidates, untested)
	}
	dir := t.TempDir()
	key := "network"
	if err := saveNativeTLSHistory(dir, key+"|measured-v1", measuredNativeProfile(candidates[3])); err != nil {
		t.Fatal(err)
	}
	got := restoreMeasuredSNICandidate([]aether.Profile{p}, dir, key, names)
	if len(got) != 2 || got[0].Value("--masque-sni") != "d.example" {
		t.Fatalf("winner not restored: %v", got)
	}
	if err := saveNativeTLSHistory(dir, key, aether.QuickScanProfile(candidates[3])); err != nil {
		t.Fatal(err)
	}
	got = restoreMeasuredSNICandidate([]aether.Profile{p}, dir, key, names)
	if len(got) != 2 || got[0].Value("--masque-sni") != "d.example" {
		t.Fatal("revalidated winner disappeared")
	}
	got = restoreMeasuredSNICandidate([]aether.Profile{p}, dir, key, "a.example,b.example")
	if len(got) != 1 {
		t.Fatal("winner outside allowed SNI pool was restored")
	}
}

func TestTransportComparisonIncludesDirectAndUDPMask(t *testing.T) {
	h3 := aether.Profile{Label: "H3", Args: []string{"--masque", "--h3"}}
	wg := aether.Profile{Label: "WG", Args: []string{"--wg"}}
	profiles := aether.WithExitNodesOptions([]aether.Profile{h3, wg}, false)
	got := transportComparisonCandidates(profiles, "masque-h3", 3)
	if len(got) != 2 || got[0].OwnedUpstream() || got[1].ExitNode() != "udp-stun" {
		t.Fatalf("H3 comparison lost direct or UDP STUN mask: %v", got)
	}
	attempts := nativeAutoAttemptProfiles(profiles)
	if len(attempts) != len(profiles)+4 {
		t.Fatalf("quick scan omitted a distinct UDP path: %v", attempts)
	}
	dir := t.TempDir()
	if err := saveNativeTLSHistory(dir, nativeMeasuredKey("network", "masque-h3"), measuredNativeProfile(got[1])); err != nil {
		t.Fatal(err)
	}
	if ranked := preferMeasuredNativeForMethod(attempts, dir, "network", "masque-h3"); ranked[0].ExitNode() != "udp-stun" || ranked[0].Method() != "masque-h3" {
		t.Fatal("H3 winner was not reapplied")
	}
	if ranked := preferMeasuredNativeForMethod(attempts, dir, "network", "auto"); ranked[0].ExitNode() != "" {
		t.Fatal("transport-only test was treated as a cross-transport winner")
	}
	if err := saveNativeTLSHistory(dir, "network", wg); err != nil {
		t.Fatal(err)
	}
	if ranked := preferMeasuredNativeForMethod(got, dir, "network", "masque-h3"); ranked[0].ExitNode() != "udp-stun" {
		t.Fatal("unrelated WireGuard success suppressed selected H3 benchmark")
	}
}

func TestMeasuredMTURequiresCompatibleProfile(t *testing.T) {
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	variants := measuredMTUCandidates(p)
	if len(variants) != 2 || p.MTU != "" {
		t.Fatal("unexpected MTU candidates")
	}
	dir := t.TempDir()
	key := "network"
	if err := saveNativeTLSHistory(dir, nativeMeasuredKey(key, "masque-h2"), measuredNativeProfile(variants[0])); err != nil {
		t.Fatal(err)
	}
	got := restoreMeasuredMTUCandidate([]aether.Profile{p}, dir, key, "masque-h2", "auto")
	if len(got) != 2 || got[1].MTU != "1360" {
		t.Fatal("verified MTU not restored")
	}
	if err := saveNativeTLSHistory(dir, key, variants[0]); err != nil {
		t.Fatal(err)
	}
	if err := saveNativeTLSHistory(dir, nativeMeasuredKey(key, "masque-h2"), p); err != nil {
		t.Fatal(err)
	}
	got = restoreMeasuredMTUCandidate([]aether.Profile{p}, dir, key, "masque-h2", "auto")
	if len(got) != 2 || got[1].MTU != "1360" {
		t.Fatal("new benchmark erased reconstructable live MTU")
	}
	p.MTU = "1400"
	if got := restoreMeasuredMTUCandidate([]aether.Profile{p}, dir, key, "masque-h2", "auto"); len(got) != 1 || got[0].MTU != "1400" {
		t.Fatal("manual MTU changed")
	}
}

func TestComparisonIncludesPreviousWinnerWithinBudget(t *testing.T) {
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	previous := measuredMTUCandidates(p)[0]
	id := previous.ID()
	got := includePreviousComparisonWinner([]aether.Profile{p}, []aether.Profile{p, previous}, id, 1)
	if len(got) != 1 || got[0].ID() != id {
		t.Fatal("previous winner not tested within budget")
	}
}

func TestAxisComparisonRestoresOnlyAllowedSNIs(t *testing.T) {
	o, _ := tlsshape.ParseOptions("auto", "auto", "auto")
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	candidates, remaining := comparisonAxisProfiles([]aether.Profile{p}, o, "masque-h2", "sni", 3)
	if len(candidates) != 3 || remaining == 0 || candidates[2].Value("--masque-sni") != tlsshape.SNICandidates[2] {
		t.Fatalf("unexpected quick SNI scan: %v, %d", candidates, remaining)
	}
	dir := t.TempDir()
	if err := saveNativeTLSHistory(dir, nativeMeasuredKey("network", "masque-h2"), measuredNativeProfile(candidates[2])); err != nil {
		t.Fatal(err)
	}
	got := restoreMeasuredAxisCandidate([]aether.Profile{p}, dir, "network", "masque-h2", o)
	if len(got) != 2 || got[1].Value("--masque-sni") != tlsshape.SNICandidates[2] {
		t.Fatal("verified candidate not restored")
	}
	o.SNI = "example.org"
	if got := restoreMeasuredAxisCandidate([]aether.Profile{p}, dir, "network", "masque-h2", o); len(got) != 1 {
		t.Fatal("manual SNI was overridden")
	}
}

func TestNativeComparisonCancellationKeepsStoppingStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	nativeCompareMu.Lock()
	nativeCompareCancel = cancel
	nativeCompareStatus = "Preparing"
	nativeCompareStopping = false
	nativeCompareMu.Unlock()
	t.Cleanup(func() {
		cancel()
		nativeCompareMu.Lock()
		nativeCompareCancel = nil
		nativeCompareStopping = false
		nativeCompareStatus = ""
		nativeCompareMu.Unlock()
	})
	CancelAetherNativeComparison()
	setNativeCompareStatus("Candidate 2")
	if ctx.Err() != context.Canceled || AetherNativeComparisonStatus() != "Stopping comparison…" {
		t.Fatal("cancelled comparison resumed progress")
	}
}

func TestNativeComparisonRejectsLargeLatencyTradeoff(t *testing.T) {
	low := nativeComparisonSample{successes: 8, attempts: 8, latency: 80 * time.Millisecond, bytesPerSecond: 100 << 10}
	high := nativeComparisonSample{successes: 8, attempts: 8, latency: 320 * time.Millisecond, bytesPerSecond: 2 << 20}
	if !betterNativeSample(low, high) || betterNativeSample(high, low) {
		t.Fatal("high latency defeated a reliable low-latency route")
	}
}

func TestQUICFingerprintComparisonUsesTLS13(t *testing.T) {
	o, _ := tlsshape.ParseOptions("auto", "auto", "auto")
	p := aether.Profile{Label: "Gool H3", Args: []string{"--gool", "--h3"}}
	got := axisVariants(p, o, "fingerprint")
	if len(got) < 3 || got[2].Value("--tls13-ciphers") == "" || got[2].Has("--tls-ciphers") {
		t.Fatalf("QUIC candidates do not exercise TLS 1.3: %v", got)
	}
}
