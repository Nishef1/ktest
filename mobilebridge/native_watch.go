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
	nativeWatchWake     = 3 * time.Second
	nativeWatchDozing   = time.Minute
	nativeWatchProbeFor = 10 * time.Second
	nativeWatchSilent   = 2
	nativeWatchFailures = 4
	nativeWatchAwakened = 3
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
	woke, urgent                  bool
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
	if s.woke {
		return now.Sub(s.probed) >= nativeWatchWake && now.Sub(s.lastDown) >= nativeWatchWake
	}
	if s.failures > 0 {
		switch {
		case !s.screenOn:
			return now.Sub(s.probed) >= nativeWatchDozing
		case s.urgent:
			return now.Sub(s.probed) >= nativeWatchWake
		}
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

func wallClock() time.Time { return time.Now().Round(0) }

func superviseNativeLiveness(ctx context.Context, n *nativeCore, mode string,
	probe func(context.Context, string, string) (observedExit, error), onDead func()) {
	timer := time.NewTimer(nativeWatchTick)
	defer timer.Stop()
	healthy := wallClock()
	probed := healthy
	failures := 0
	urgent := false
	for {
		woke := false
		select {
		case <-ctx.Done():
			return
		case <-n.done:
			return
		case <-nativeScreenWake:
			woke, urgent = true, true
		case <-timer.C:
		}
		screenOn := !nativeScreenOff.Load()
		urgent = urgent && screenOn
		signals := nativeSignals{
			lastUp:      smartproxy.LastCoreUpstream(n.address),
			lastDown:    smartproxy.LastCoreDownstream(n.address),
			lastFailure: smartproxy.LastCoreFailure(n.address),
			healthy:     healthy,
			probed:      probed,
			failures:    failures,
			screenOn:    screenOn,
			country:     n.requestedCountry != "",
			woke:        woke,
			urgent:      urgent,
		}
		if nativeProbeDue(signals, wallClock()) {
			probeCtx, stop := context.WithTimeout(ctx, nativeWatchProbeFor)
			_, err := probe(probeCtx, mode, n.address)
			stop()
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return
			}
			probed = wallClock()
			if err == nil {
				healthy, failures, urgent = probed, 0, false
				n.silent.Store(false)
			} else {
				failures++
				n.silent.Store(failures >= nativeWatchSilent)
				limit := nativeWatchFailures
				if urgent {
					limit = nativeWatchAwakened
				}
				if failures >= limit {
					onDead()
					return
				}
			}
		} else if woke && failures == 0 {
			urgent = false
		}
		interval := nativeWatchTick
		switch {
		case urgent && failures > 0:
			interval = nativeWatchWake
		case nativeScreenOff.Load():
			interval = nativeWatchIdleTick
		}
		timer.Reset(interval)
	}
}
