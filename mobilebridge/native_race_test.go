package mobilebridge

import (
	"context"
	"errors"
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
	core, checked, winner, err := raceNativeProfiles(context.Background(), nativeOptions{}, wave, 10*time.Millisecond, launch, wait)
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
