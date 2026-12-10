package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestTunnelReadinessDoesNotImposeAnUnconditionalStartupWait(t *testing.T) {
	began := time.Now()
	if err := waitTunnelReady(context.Background(), make(chan struct{}), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if time.Since(began) > time.Second {
		t.Fatal("ready adapter incurred a fixed startup wait")
	}
}

func TestTunnelReadinessRejectsExitAndCancellation(t *testing.T) {
	done := make(chan struct{})
	close(done)
	if err := waitTunnelReady(context.Background(), done, func() bool { return true }); err == nil {
		t.Fatal("exited tunnel considered ready")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitTunnelReady(ctx, make(chan struct{}), func() bool { return true }); err != context.Canceled {
		t.Fatal(err)
	}
}

func TestSystemRouteProofRequiresTheTunnelSource(t *testing.T) {
	for _, c := range []struct {
		output string
		ok     bool
	}{
		{"204|172.19.0.1", true}, {"200|fdfe:dcba:9876::1", true},
		{"204|192.168.1.2", false}, {"204|", false}, {"500|172.19.0.1", false},
	} {
		if got := parseSystemRouteResult("https://example.com", c.output, nil); got.ok != c.ok {
			t.Fatalf("%q: %+v", c.output, got)
		}
	}
}

func TestTunnelRestoresResolverOnceEvenAfterNativeExitAndManualStop(t *testing.T) {
	var calls atomic.Int32
	tn := &tunnel{done: make(chan struct{}), restore: func() { calls.Add(1) }}
	if !tn.active() || (*tunnel)(nil).active() {
		t.Fatal("unexpected tunnel activity")
	}
	close(tn.done)
	if tn.active() {
		t.Fatal("exited native tunnel still reported active")
	}
	tn.restoreDNS()
	tn.restoreDNS()
	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver cleanup executed %d times", got)
	}
}

func TestTunRetryDelayIsBounded(t *testing.T) {
	if got := tunRetryDelay(1); got != 10*time.Second {
		t.Fatalf("first retry: %s", got)
	}
	if got := tunRetryDelay(2); got != 30*time.Second {
		t.Fatalf("later retry: %s", got)
	}
}

func TestSystemRouteProbeCancelsSlowSiblingAfterProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{})
	stopped := make(chan struct{})
	results := systemRouteProbeWith(ctx, []string{"slow", "fast"}, func(ctx context.Context, url string) routeResult {
		if url == "slow" {
			close(started)
			<-ctx.Done()
			close(stopped)
			return routeResult{url: url}
		}
		<-started
		return routeResult{url: url, ok: true}
	})
	if ctx.Err() != nil || !results[1].ok || results[0].ok {
		t.Fatalf("first verified system route failed to cancel sibling: %+v", results)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("slow probe survived return")
	}
}

func TestSystemRouteProbeDoesNotPromoteFailedRoutes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var calls atomic.Int32
	results := systemRouteProbeWith(ctx, []string{"one", "two"}, func(ctx context.Context, url string) routeResult {
		calls.Add(1)
		return routeResult{url: url}
	})
	if results[0].ok || results[1].ok || calls.Load() != 4 {
		t.Fatalf("failed routes did not retain bounded retry: %+v, calls=%d", results, calls.Load())
	}
	cancel()
	results = systemRouteProbeWith(ctx, []string{"one", "two"}, func(ctx context.Context, url string) routeResult {
		calls.Add(1)
		return routeResult{url: url}
	})
	if results[0].ok || results[1].ok || calls.Load() != 4 {
		t.Fatalf("canceled verification launched a probe: %+v, calls=%d", results, calls.Load())
	}
}
