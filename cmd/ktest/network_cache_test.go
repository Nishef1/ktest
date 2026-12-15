package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNetworkMeasurementsAreIsolatedAndExpireWithoutAuthorizingExits(t *testing.T) {
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	p1 := aetherProfile{Label: "fast but less reliable", Args: []string{"--masque", "--h3"}}
	p2 := aetherProfile{Label: "stable", Args: []string{"--masque", "--h2"}}
	fast := measurementFor(p1)
	fast.State, fast.Attempts, fast.Successes, fast.LatencyMS = "verified", 4, 3, 50
	fast.ExitIP, fast.Country = "1.1.1.1", "US"
	stable := measurementFor(p2)
	stable.State, stable.Attempts, stable.Successes, stable.LatencyMS = "verified", 4, 4, 300
	stable.ExitIP, stable.Country = "8.8.8.8", "DE"
	if err := saveMeasurement("network-a", "core-a", fast); err != nil {
		t.Fatal(err)
	}
	if err := saveMeasurement("network-a", "core-a", stable); err != nil {
		t.Fatal(err)
	}
	history, err := cachedNetwork("network-a", "core-a")
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aetherProfile{p1, p2}
	if measuredProfilesFirst(profiles, history, ModeFast)[0].ID() != p1.ID() {
		t.Fatal("Fast ignored lower measured latency")
	}
	if measuredProfilesFirst(profiles, history, ModeBalanced)[0].ID() != p2.ID() {
		t.Fatal("Balanced ignored reliability")
	}
	for _, key := range []struct{ network, core string }{{"network-b", "core-a"}, {"network-a", "core-b"}} {
		p, err := cachedNetwork(key.network, key.core)
		if err != nil || len(p.Results) != 0 {
			t.Fatal("reused another network/core", p, err)
		}
	}
	fast.Checked = time.Now().Add(-25 * time.Hour)
	history.Results[p1.ID()] = fast
	if measuredProfilesFirst(profiles, history, ModeFast)[0].ID() != p2.ID() {
		t.Fatal("expired measurement won")
	}
	stable.State = "timeout"
	stable.Checked = time.Now()
	history.Results[p2.ID()] = stable
	if measuredProfilesFirst(profiles, history, ModeBalanced)[0].ID() != p1.ID() {
		t.Fatal("recent timeout did not yield to an untested/stale alternative")
	}
	// Cached data is deliberately not a smartproxy.Upstream or a verification lease.
	var out bytes.Buffer
	printNetworkRecommendations(plainTerm(&out), "network-a", "core-a", profiles)
	if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), "live exit verification is required") {
		t.Fatal("cached recommendation advertised as live", out.String())
	}
}

func TestNetworkCachePreservesCorruptFilesAndConcurrentMeasurements(t *testing.T) {
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := aetherProfile{Label: name}
			if err := saveMeasurement("network", "core", measurementFor(p)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	p, err := cachedNetwork("network", "core")
	if err != nil || len(p.Results) != 3 {
		t.Fatal("concurrent results lost", p, err)
	}
	bad := []byte("{broken cache")
	if err := os.WriteFile(networkCacheFile(), bad, 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveMeasurement("network", "core", measurementFor(aetherProfile{Label: "new"})); err == nil {
		t.Fatal("corrupt cache silently replaced")
	}
	got, _ := os.ReadFile(networkCacheFile())
	if !bytes.Equal(got, bad) {
		t.Fatal("corrupt cache changed")
	}
}

func TestCarrierMeasurementsNeverBecomeForeignAIRecommendations(t *testing.T) {
	p := aetherProfile{Label: "local-country WARP", Args: []string{"--masque", "--h2"}}
	r := measurementFor(p)
	r.State, r.Attempts, r.Successes, r.LatencyMS = "carrier", 6, 5, 100
	r.ExitIP, r.Country = "1.1.1.1", "IR"
	for _, mode := range []ConnectionMode{ModeFast, ModeBalanced, ModeWindscribeAether, ModeAether} {
		if measurementScore(r, mode) >= 1e12 {
			t.Errorf("%s rejected a usable carrier", mode)
		}
	}
	for _, mode := range []ConnectionMode{ModePsiphon, ModeTor} {
		if measurementScore(r, mode) < 1e12 {
			t.Errorf("%s accepted IR as a foreign exit", mode)
		}
	}
	r.State = "verified" // Even a mislabeled cache entry cannot upgrade eligibility.
	if measurementScore(r, ModePsiphon) < 1e12 {
		t.Fatal("cached label bypassed location policy")
	}
}

func TestProfileStateStaysWithTransportAfterReorderingAndECHRefresh(t *testing.T) {
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	p := aetherProfile{Label: "h2", Args: []string{"--masque", "--h2", "--ech", "old", "--enroll-address", "1.2.3.4"}}
	q := aetherProfile{Label: p.Label, Args: []string{"--masque", "--h2", "--ech", "new", "--enroll-address", "2.3.4.5"}}
	if p.ID() != q.ID() {
		t.Fatal("ECH refresh invalidated stable profile identity")
	}
	first := enrollmentArg(aetherRunArgs(0, p, 10830), "--config")
	second := enrollmentArg(aetherRunArgs(4, q, 10834), "--config")
	if first != second || filepath.Dir(first) != warpDir() {
		t.Fatal("sorting mixed profile state", first, second)
	}
	q.Args = []string{"--masque", "--h3"}
	if q.ID() == p.ID() {
		t.Fatal("different transports share state")
	}
	t.Setenv("KTEST_NETWORK_ID", "wifi-a")
	a := networkSignature(context.Background())
	t.Setenv("KTEST_NETWORK_ID", "wifi-b")
	if a == networkSignature(context.Background()) || strings.Contains(a, "wifi") {
		t.Fatal("network identity was not isolated/hashed")
	}
}

func TestWindscribeCarrierScoreFavoursThroughput(t *testing.T) {
	slow := aetherMeasurement{State: "carrier", Checked: time.Now(), Attempts: 9, Successes: 8, LatencyMS: 500, ExitIP: "104.28.214.161", Country: "IR", BytesPerSecond: 100 << 10, UploadPerSecond: 100 << 10, TransferAttempted: true}
	fast := slow
	fast.LatencyMS = 520
	fast.BytesPerSecond = 3 << 20
	fast.UploadPerSecond = 3 << 20
	if measurementScore(fast, ModeWindscribeAether) >= measurementScore(slow, ModeWindscribeAether) {
		t.Fatal("a much faster carrier lost to a marginally lower-latency slow one")
	}
	if measurementScore(fast, ModeAether) >= measurementScore(slow, ModeAether) {
		t.Fatal("Aether mode ignored carrier throughput")
	}
	partial := fast
	partial.UploadPerSecond = 0
	if measurementScore(partial, ModeAether) < measurementScore(slow, ModeAether) {
		t.Fatal("download-only measurement outranked a complete sample")
	}
	foreignSlow := slow
	foreignSlow.State = "verified"
	foreignSlow.Country = "DE"
	foreignFast := fast
	foreignFast.State = "verified"
	foreignFast.Country = "DE"
	if measurementScore(foreignFast, ModeTor) <= measurementScore(foreignSlow, ModeTor) {
		t.Fatal("non-carrier modes stopped deciding on latency alone")
	}
}

func TestDesktopMTUCandidatesRespectManualAndColdStartup(t *testing.T) {
	p := aetherProfile{Label: "H2", Args: []string{"--masque", "--h2"}}
	history := networkProfile{}
	if got := desktopMTUCandidates([]aetherProfile{p}, history, ModeAether, false); len(got) != 1 {
		t.Fatal("cold startup unexpectedly added MTU variants")
	}
	if got := desktopMTUCandidates([]aetherProfile{p}, history, ModeAether, true); len(got) != 3 || got[1].MTU != "1360" {
		t.Fatal("diagnostic MTU variants missing")
	}
	p.MTU = "1400"
	if got := desktopMTUCandidates([]aetherProfile{p}, history, ModeAether, true); len(got) != 1 || got[0].MTU != "1400" {
		t.Fatal("manual MTU overridden")
	}
}

func TestTransferCacheDoesNotRestoreFailedSample(t *testing.T) {
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	r := aetherMeasurement{ID: "route", State: "verified", Checked: time.Now(), BytesPerSecond: 1024, UploadPerSecond: 2048, TransferAttempted: true}
	if err := saveMeasurement("network", "core", r); err != nil {
		t.Fatal(err)
	}
	r.Checked = time.Now()
	r.BytesPerSecond, r.UploadPerSecond, r.TransferAttempted = 0, 0, false
	if err := saveMeasurement("network", "core", r); err != nil {
		t.Fatal(err)
	}
	p, err := cachedNetwork("network", "core")
	if err != nil || p.Results[r.ID].UploadPerSecond != 2048 {
		t.Fatal("ordinary reachability check discarded transfer evidence", err)
	}
	r.Checked = time.Now()
	r.TransferAttempted = true
	if err := saveMeasurement("network", "core", r); err != nil {
		t.Fatal(err)
	}
	p, err = cachedNetwork("network", "core")
	if err != nil || p.Results[r.ID].BytesPerSecond != 0 || p.Results[r.ID].UploadPerSecond != 0 {
		t.Fatal("failed transfer restored obsolete speed", err)
	}
}
