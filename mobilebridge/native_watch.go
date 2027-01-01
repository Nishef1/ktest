package mobilebridge

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

const (
	nativeWatchTick     = 5 * time.Second
	nativeWatchIdleTick = 20 * time.Second
	nativeWatchSpacing  = 15 * time.Second
	nativeWatchSilence  = 20 * time.Second
	nativeWatchRecent   = 60 * time.Second
	nativeWatchQuiet    = 45 * time.Second
	nativeWatchCountry  = time.Minute
	nativeWatchRetry    = 10 * time.Second
	nativeWatchProbeFor = 10 * time.Second
	nativeWatchSilent   = 2
	nativeWatchFailures = 4
)

var (
	nativeScreenOff  atomic.Bool
	nativeScreenWake = make(chan struct{}, 1)
	nativeAliveHosts = []string{"1.1.1.1", "1.0.0.1"}
)

func SetScreenInteractive(on bool) {
	if nativeScreenOff.Swap(!on) && on {
		select {
		case nativeScreenWake <- struct{}{}:
		default:
		}
	}
}

func nativeAlive(ctx context.Context, address string) error {
	var last error
	for _, host := range nativeAliveHosts {
		conn, err := smartproxy.DialVia(ctx, address, host, "443", nativeWatchProbeFor/2)
		if err == nil {
			return conn.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last = err
	}
	return last
}

func (n *nativeCore) watchProbe(ctx context.Context, mode, address string) (observedExit, error) {
	if n.requestedCountry != "" {
		return n.verifyExit(ctx, mode, address)
	}
	return observedExit{}, nativeAlive(ctx, address)
}

func TunnelAnswering() bool {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return activeProxy == nil || activeProxy.native == nil || !activeProxy.native.silent.Load()
}

type nativeSignals struct {
	lastUp, lastDown, lastFailure time.Time
	healthy, probed               time.Time
	failures                      int
	screenOn, country             bool
}

func nativeStalled(lastUp, lastDown, now time.Time, silence, recent time.Duration) bool {
	if lastUp.IsZero() || now.Sub(lastUp) > recent {
		return false
	}
	if !lastDown.IsZero() && !lastDown.Before(lastUp.Add(-silence)) {
		return false
	}
	return true
}

func nativeProbeDue(s nativeSignals, now time.Time) bool {
	if s.failures > 0 {
		return now.Sub(s.probed) >= nativeWatchRetry
	}
	if now.Sub(s.probed) < nativeWatchSpacing {
		return false
	}
	if s.lastFailure.After(s.healthy) && s.lastFailure.After(s.lastDown) {
		return true
	}
	if s.lastUp.After(s.healthy) && nativeStalled(s.lastUp, s.lastDown, now, nativeWatchSilence, nativeWatchRecent) {
		return true
	}
	if s.country && now.Sub(s.lastUp) <= nativeWatchRecent && now.Sub(s.probed) >= nativeWatchCountry {
		return true
	}
	return s.screenOn && now.Sub(s.healthy) >= nativeWatchQuiet && now.Sub(s.lastDown) >= nativeWatchQuiet
}

func superviseNativeLiveness(ctx context.Context, n *nativeCore, mode string,
	probe func(context.Context, string, string) (observedExit, error), onDead func()) {
	timer := time.NewTimer(nativeWatchTick)
	defer timer.Stop()
	healthy := time.Now()
	probed := healthy
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.done:
			return
		case <-nativeScreenWake:
		case <-timer.C:
		}
		interval := nativeWatchTick
		if nativeScreenOff.Load() && failures == 0 {
			interval = nativeWatchIdleTick
		}
		timer.Reset(interval)
		signals := nativeSignals{
			lastUp:      smartproxy.LastCoreUpstream(n.address),
			lastDown:    smartproxy.LastCoreDownstream(n.address),
			lastFailure: smartproxy.LastCoreFailure(n.address),
			healthy:     healthy,
			probed:      probed,
			failures:    failures,
			screenOn:    !nativeScreenOff.Load(),
			country:     n.requestedCountry != "",
		}
		if !nativeProbeDue(signals, time.Now()) {
			continue
		}
		probeCtx, stop := context.WithTimeout(ctx, nativeWatchProbeFor)
		_, err := probe(probeCtx, mode, n.address)
		stop()
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return
		}
		probed = time.Now()
		if err == nil {
			healthy, failures = probed, 0
			n.silent.Store(false)
			continue
		}
		failures++
		n.silent.Store(failures >= nativeWatchSilent)
		if failures >= nativeWatchFailures {
			onDead()
			return
		}
	}
}
