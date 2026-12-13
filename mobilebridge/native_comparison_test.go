package mobilebridge

import (
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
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
