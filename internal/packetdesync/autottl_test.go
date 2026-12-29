package packetdesync

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCalibrateDecoyTTLConvergesToLowestWorkingHop(t *testing.T) {
	var seen []int
	res, err := CalibrateDecoyTTL(context.Background(), func(_ context.Context, ttl int) (bool, error) {
		seen = append(seen, ttl)
		return ttl >= 4 && ttl <= 7, nil
	}, MinAutoTTL, MaxAutoTTL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Found || res.TTL != 4 {
		t.Fatalf("got found=%v ttl=%d, want found=true ttl=4", res.Found, res.TTL)
	}
	if len(seen) != 3 || seen[0] != 2 || seen[1] != 3 || seen[2] != 4 {
		t.Fatalf("unexpected probe sequence: %v", seen)
	}
}

func TestCalibrateDecoyTTLFallbackWhenNoneWork(t *testing.T) {
	res, err := CalibrateDecoyTTL(context.Background(), func(_ context.Context, ttl int) (bool, error) {
		if ttl == 3 {
			return false, errors.New("reset")
		}
		return false, nil
	}, MinAutoTTL, MaxAutoTTL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Found {
		t.Fatalf("expected Found=false")
	}
	if res.TTL != DefaultDecoyTTL {
		t.Fatalf("got fallback TTL %d, want %d", res.TTL, DefaultDecoyTTL)
	}
	if len(res.Tried) != MaxAutoTTL-MinAutoTTL+1 {
		t.Fatalf("expected %d attempts, got %d", MaxAutoTTL-MinAutoTTL+1, len(res.Tried))
	}
}

func TestCalibrateDecoyTTLRespectsContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := CalibrateDecoyTTL(ctx, func(_ context.Context, _ int) (bool, error) {
		t.Fatal("probe should not run on canceled context")
		return false, nil
	}, MinAutoTTL, MaxAutoTTL)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestAutoTTLCacheHitExpiryAndInvalidation(t *testing.T) {
	cache := NewAutoTTLCache(time.Hour)
	now := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return now }

	calls := 0
	probe := func(_ context.Context, ttl int) (bool, error) {
		calls++
		return ttl == 6, nil
	}

	res1, fromCache, err := cache.LoadOrCalibrate(context.Background(), "isp-a", probe)
	if err != nil || fromCache || !res1.Found || res1.TTL != 6 {
		t.Fatalf("first call unexpected: res=%+v fromCache=%v err=%v", res1, fromCache, err)
	}
	res2, fromCache, err := cache.LoadOrCalibrate(context.Background(), "isp-a", probe)
	if err != nil || !fromCache || res2.TTL != 6 {
		t.Fatalf("second call should hit cache: res=%+v fromCache=%v err=%v", res2, fromCache, err)
	}
	if calls != 5 { // 2,3,4,5,6 once only
		t.Fatalf("expected 5 probe calls, got %d", calls)
	}

	// Network change (different key) must calibrate independently.
	res3, fromCache, err := cache.LoadOrCalibrate(context.Background(), "isp-b", func(_ context.Context, ttl int) (bool, error) {
		return ttl == 3, nil
	})
	if err != nil || fromCache || res3.TTL != 3 {
		t.Fatalf("different network should not reuse isp-a: res=%+v fromCache=%v err=%v", res3, fromCache, err)
	}

	// Invalidate removes only the targeted key.
	cache.Invalidate("isp-a")
	if _, ok := cache.Get("isp-a"); ok {
		t.Fatal("isp-a should be invalidated")
	}
	if _, ok := cache.Get("isp-b"); !ok {
		t.Fatal("isp-b should remain cached")
	}

	// Expiry invalidates stale entry.
	now = now.Add(2 * time.Hour)
	if _, ok := cache.Get("isp-b"); ok {
		t.Fatal("isp-b should be expired")
	}
}
