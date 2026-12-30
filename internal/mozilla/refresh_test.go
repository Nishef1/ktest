package mozilla

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentRejectionsRefreshOnce(t *testing.T) {
	var mints atomic.Int32
	relay := &Relay{onRefresh: func(context.Context) (string, error) {
		mints.Add(1)
		return "fresh", nil
	}}
	relay.jwt.Store("stale")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := relay.refreshJWT(context.Background(), "stale")
			if err != nil || got != "fresh" {
				t.Errorf("refreshJWT = %q, %v", got, err)
			}
		}()
	}
	wg.Wait()
	if mints.Load() != 1 {
		t.Fatalf("ProxyPass minted %d times, want 1", mints.Load())
	}
}

func TestParseServerListSkipsNonCountryEntries(t *testing.T) {
	city := `[{"code":"x","name":"X","servers":[{"hostname":"a.example","port":2499}]}]`
	list, err := ParseServerList([]byte(`{"data":[{"code":"REC","cities":` + city + `},{"code":"DE","cities":` + city + `}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Code != "de" {
		t.Fatalf("countries = %+v, want only de", list)
	}
}
