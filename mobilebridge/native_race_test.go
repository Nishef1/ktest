package mobilebridge

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestPickRaceWavePrefersDistinctTransports(t *testing.T) {
	attempts := []aether.Profile{
		{Label: "H3 STUN", Args: []string{"--masque", "--h3", "--upstream", aether.ExitNodeURL("udp-stun")}},
		{Label: "H3 STUN dup", Args: []string{"--masque", "--h3", "--upstream", aether.ExitNodeURL("udp-stun")}},
		{Label: "H3 direct", Args: []string{"--masque", "--h3"}},
		{Label: "H2", Args: []string{"--masque", "--h2"}},
		{Label: "WG", Args: []string{"--wg"}},
	}
	wave, rest := pickRaceWave(attempts, 3)
	if len(wave) != 3 || wave[0].Label != "H3 STUN" || wave[1].Label != "H3 direct" || wave[2].Label != "H2" {
		t.Fatalf("unexpected wave: %+v", wave)
	}
	if len(rest) != 2 || rest[0].Label != "H3 STUN dup" || rest[1].Label != "WG" {
		t.Fatalf("unexpected rest: %+v", rest)
	}
}

func TestRaceNativeProfilesReturnsFastWinnerAndCancelsLosers(t *testing.T) {
	wave := []aether.Profile{
		{Label: "Slow H2", Args: []string{"--masque", "--h2"}},
		{Label: "Fast H3 STUN", Args: []string{"--masque", "--h3", "--upstream", aether.ExitNodeURL("udp-stun")}},
		{Label: "Failing WG", Args: []string{"--wg"}},
	}
	var slowCanceled atomic.Bool
	var loserStopped atomic.Bool

	launch := func(ctx context.Context, _ string, o nativeOptions) (*nativeCore, error) {
		p := *o.profile
		if !p.Has("--no-quick-reconnect") {
			t.Errorf("parallel worker %s missed --no-quick-reconnect", p.Label)
		}
		if !o.skipGatewayMemory {
			t.Errorf("parallel worker %s must skip shared gatewayMemory", p.Label)
		}
		if p.Method() == "wireguard" {
			return nil, errors.New("wg scan failed")
		}
		done := make(chan struct{})
		cancel := func() {
			if p.Method() == "masque-h2" {
				slowCanceled.Store(true)
				loserStopped.Store(true)
			}
			select {
			case <-done:
			default:
				close(done)
			}
		}
		return &nativeCore{method: p.Method(), cancel: cancel, done: done}, nil
	}

	wait := func(ctx context.Context, _ string, core *nativeCore) (observedExit, error) {
		if core.method == "masque-h3" {
			return observedExit{IP: "104.28.246.163", Region: "IR"}, nil
		}
		<-ctx.Done()
		return observedExit{}, ctx.Err()
	}

	start := time.Now()
	core, checked, winner, err := raceNativeProfiles(context.Background(), nativeOptions{}, wave, 10*time.Millisecond, false, nil, launch, wait)
	if err != nil {
		t.Fatalf("raceNativeProfiles failed: %v", err)
	}
	defer core.stop()
	if winner.Label != "Fast H3 STUN" || checked.IP != "104.28.246.163" {
		t.Fatalf("unexpected winner: %+v %+v", winner, checked)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("fast winner blocked by slow candidate: %s", time.Since(start))
	}
	if !slowCanceled.Load() || !loserStopped.Load() {
		t.Fatal("losing slow candidate was not canceled and stopped")
	}
}

func TestASilentRememberedRouteIsPassedOver(t *testing.T) {
	wave := []aether.Profile{
		{Label: "Remembered", Args: []string{"--masque", "--h2"}},
		{Label: "Second", Args: []string{"--masque", "--h2", "--sni", "b.example"}},
	}
	var launched atomic.Int32
	silent := true
	launch := func(_ context.Context, _ string, o nativeOptions) (*nativeCore, error) {
		first := launched.Add(1) == 1
		if first == o.skipGatewayMemory {
			t.Errorf("gateway memory belongs to the remembered route only: %s", o.profile.Label)
		}
		done := make(chan struct{})
		var once sync.Once
		return &nativeCore{method: o.profile.Value("--sni"), cancel: func() { once.Do(func() { close(done) }) }, done: done}, nil
	}
	wait := func(ctx context.Context, _ string, core *nativeCore) (observedExit, error) {
		if core.method == "" && silent {
			<-ctx.Done()
			return observedExit{}, ctx.Err()
		}
		return observedExit{IP: "104.28.246.163"}, nil
	}
	core, _, winner, err := raceNativeProfiles(t.Context(), nativeOptions{}, wave, 30*time.Millisecond, true, nil, launch, wait)
	if err != nil || winner.Label != "Second" {
		t.Fatal(winner.Label, err)
	}
	core.stop()
	silent = false
	launched.Store(0)
	core, _, winner, err = raceNativeProfiles(t.Context(), nativeOptions{}, wave, time.Minute, true, nil, launch, wait)
	if err != nil || winner.Label != "Remembered" || launched.Load() != 1 {
		t.Fatal(winner.Label, launched.Load(), err)
	}
	core.stop()
}

func TestHedgingSkipsTheSameRouteWithAnotherScan(t *testing.T) {
	plain := aether.Profile{Label: "a", Args: []string{"--masque", "--h2"}}
	other := aether.Profile{Label: "b", Args: []string{"--masque", "--h2", "--sni", "b.example"}}
	wave, rest := pickHedgeWave([]aether.Profile{aether.QuickScanProfile(plain), plain, other}, 3)
	if len(wave) != 2 || wave[1].Label != "b" || len(rest) != 1 || rest[0].Label != "a" {
		t.Fatalf("%+v %+v", wave, rest)
	}
}

func TestACalibratedRouteJoinsTheRunningRace(t *testing.T) {
	wave := []aether.Profile{
		{Label: "A", Args: []string{"--masque", "--h2"}},
		{Label: "B", Args: []string{"--masque", "--h2", "--sni", "b.example"}},
	}
	late := make(chan []aether.Profile, 1)
	late <- []aether.Profile{wave[0], {Label: "Measured", Args: []string{"--masque", "--h2", "--sni", "c.example"}}}
	close(late)
	launch := func(_ context.Context, _ string, o nativeOptions) (*nativeCore, error) {
		done := make(chan struct{})
		var once sync.Once
		return &nativeCore{method: o.profile.Value("--sni"), cancel: func() { once.Do(func() { close(done) }) }, done: done}, nil
	}
	wait := func(ctx context.Context, _ string, core *nativeCore) (observedExit, error) {
		if core.method == "c.example" {
			return observedExit{IP: "104.28.246.163"}, nil
		}
		<-ctx.Done()
		return observedExit{}, ctx.Err()
	}
	core, _, winner, err := raceNativeProfiles(t.Context(), nativeOptions{}, wave, 10*time.Millisecond, false, late, launch, wait)
	if err != nil || winner.Label != "Measured" {
		t.Fatal(winner.Label, err)
	}
	core.stop()
}

func TestColdDiscoveryDoesNotHoldTheFirstAttempt(t *testing.T) {
	known := []aether.Profile{{Label: "known", Args: []string{"--masque", "--h2"}}}
	measured := []aether.Profile{{Label: "measured", Args: []string{"--masque", "--h2", "--sni", "c.example"}}}
	release := make(chan struct{})
	slow := func(ctx context.Context) {
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	none := func(context.Context) (string, string) { return "", "" }
	build := func(string, string) ([]aether.Profile, error) { return measured, nil }
	began := time.Now()
	discovery := runColdDiscovery(t.Context(), slow, none, nil, build)
	defer discovery.stop()
	first, late := discovery.first(known)
	if first[0].Label != "known" || late == nil || time.Since(began) > 3*coldGrace {
		t.Fatal(first, late == nil, time.Since(began))
	}
	close(release)
	if all := discovery.all(known); len(all) != 2 || all[0].Label != "measured" {
		t.Fatalf("%+v", all)
	}
	fast := runColdDiscovery(t.Context(), func(context.Context) {}, none, nil, build)
	defer fast.stop()
	if first, late := fast.first(known); first[0].Label != "measured" || late != nil {
		t.Fatal("quick measurements must be used at once")
	}
}
