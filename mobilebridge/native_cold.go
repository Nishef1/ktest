package mobilebridge

import (
	"context"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/pathdiag"
)

const coldGrace = 1500 * time.Millisecond

type coldDiscovery struct {
	cancel   context.CancelFunc
	finished chan struct{}
	late     chan []aether.Profile
	found    []aether.Profile
}

func (d *coldDiscovery) stop() { d.cancel() }

func startColdDiscovery(ctx context.Context, o nativeOptions, ech bool, build func(ech, ip string) ([]aether.Profile, error)) *coldDiscovery {
	calibrate := func(ctx context.Context) {
		if nativeTLSCalibrationEligible(o.method, currentAetherTLS()) {
			refreshMobileTLSShape(ctx, o.privateDir, false)
		}
	}
	discover := func(context.Context) (string, string) { return "", "" }
	if ech {
		discover = discoverNativeECH
	}
	var classify func(context.Context) pathdiag.FirewallProfile
	if automaticMethod(o.method) && o.profile == nil {
		classify = classifyForActiveNetwork
	}
	return runColdDiscovery(ctx, calibrate, discover, classify, build)
}

func runColdDiscovery(ctx context.Context, calibrate func(context.Context), discover func(context.Context) (string, string),
	classify func(context.Context) pathdiag.FirewallProfile, build func(ech, ip string) ([]aether.Profile, error)) *coldDiscovery {
	ctx, cancel := context.WithCancel(ctx)
	d := &coldDiscovery{cancel: cancel, finished: make(chan struct{}), late: make(chan []aether.Profile, 1)}
	var ech, ip string
	var firewall pathdiag.FirewallProfile
	var work sync.WaitGroup
	work.Go(func() { calibrate(ctx) })
	work.Go(func() { ech, ip = discover(ctx) })
	if classify != nil {
		work.Go(func() { firewall = classify(ctx) })
	}
	go func() {
		defer close(d.finished)
		defer close(d.late)
		work.Wait()
		if ctx.Err() != nil {
			return
		}
		found, err := build(ech, ip)
		if err != nil {
			return
		}
		if classify != nil {
			found = orderProfilesForFirewall(found, firewall)
		}
		d.found = found
		d.late <- found
	}()
	return d
}

func (d *coldDiscovery) all(known []aether.Profile) []aether.Profile {
	<-d.finished
	return mergeNativeAttempts(nil, 0, append(append([]aether.Profile(nil), d.found...), known...))
}

func (d *coldDiscovery) first(known []aether.Profile) ([]aether.Profile, <-chan []aether.Profile) {
	grace := time.NewTimer(coldGrace)
	defer grace.Stop()
	select {
	case found, ok := <-d.late:
		if ok && len(found) > 0 {
			return found, nil
		}
		return known, nil
	case <-grace.C:
		return known, d.late
	}
}
