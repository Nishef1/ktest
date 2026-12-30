package packetdesync

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCalibrateDecoyTTLConvergesToLowestWorkingHop(t *testing.T) {
	res, err := CalibrateDecoyTTLBounded(context.Background(), time.Second, func(_ context.Context, ttl int) (bool, error) {
		return ttl >= 4 && ttl <= 7, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Found || res.TTL != 4 {
		t.Fatalf("got found=%v ttl=%d, want found=true ttl=4", res.Found, res.TTL)
	}
}

func TestCalibrateDecoyTTLFallbackWhenNoneWork(t *testing.T) {
	res, err := CalibrateDecoyTTLBounded(context.Background(), time.Second, func(_ context.Context, ttl int) (bool, error) {
		if ttl == 3 {
			return false, errors.New("reset")
		}
		return false, nil
	})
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
	_, err := CalibrateDecoyTTLBounded(ctx, time.Second, func(_ context.Context, _ int) (bool, error) {
		t.Error("probe should not run on canceled context")
		return false, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestAutoTTLCacheKeysByNetworkAndExpires(t *testing.T) {
	cache := NewAutoTTLCache(time.Hour)
	now := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return now }

	cache.Set("isp-a", AutoTTLResult{TTL: 6, Found: true})
	cache.Set("isp-b", AutoTTLResult{TTL: 3, Found: true})
	if a, ok := cache.Get("isp-a"); !ok || a.TTL != 6 {
		t.Fatalf("isp-a = %+v, %v", a, ok)
	}
	if b, ok := cache.Get("isp-b"); !ok || b.TTL != 3 {
		t.Fatalf("isp-b = %+v, %v", b, ok)
	}

	now = now.Add(2 * time.Hour)
	if _, ok := cache.Get("isp-b"); ok {
		t.Fatal("isp-b should be expired")
	}
}
