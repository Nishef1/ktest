package autoconnect

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/pathdiag"
)

func TestPenaltiesPersistExpireAndForgive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "penalties.json")
	now := time.Now()
	store := NewStore(path)
	store.now = func() time.Time { return now }
	if err := store.RecordPenalty("wifi:a", "MASQUE H2", 100); err != nil {
		t.Fatal(err)
	}

	reopened := NewStore(path)
	reopened.now = store.now
	if got := reopened.Penalties("wifi:a")["MASQUE H2"]; got != 100 {
		t.Fatalf("persisted penalty = %d, want 100", got)
	}
	if got := reopened.Penalties("wifi:b"); len(got) != 0 {
		t.Fatalf("other network inherited penalties: %v", got)
	}

	reopened.now = func() time.Time { return now.Add(PenaltyTTL + time.Second) }
	if got := reopened.Penalties("wifi:a"); len(got) != 0 {
		t.Fatalf("expired penalty still applied: %v", got)
	}

	if err := store.Forgive("wifi:a", "MASQUE H2"); err != nil {
		t.Fatal(err)
	}
	if got := store.Penalties("wifi:a"); len(got) != 0 {
		t.Fatalf("forgiven penalty still applied: %v", got)
	}
}

func TestClassifierCacheExpires(t *testing.T) {
	cache := NewClassifierCache(time.Minute)
	now := time.Now()
	cache.now = func() time.Time { return now }
	cache.Set("wifi:a", pathdiag.FirewallProfile{Label: "x"})
	if got, ok := cache.Get("wifi:a"); !ok || got.Label != "x" {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	now = now.Add(2 * time.Minute)
	if _, ok := cache.Get("wifi:a"); ok {
		t.Fatal("stale classification returned")
	}
}
