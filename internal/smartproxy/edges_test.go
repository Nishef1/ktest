package smartproxy

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestTheFastestEdgeIsUsedFirstAndRemembered(t *testing.T) {
	slow, fast, dead := "104.24.4.6", "104.24.4.7", "104.24.4.8"
	config := Config{
		Upstreams:   []Upstream{{Name: "direct", Addr: "127.0.0.1:9"}},
		HistoryFile: filepath.Join(t.TempDir(), "routes.json"),
		HistoryKey:  "home",
		KnownEdges:  []string{dead, slow, fast, "192.0.2.1"},
		ProbeEdge: func(_ context.Context, address string) bool {
			switch address {
			case slow:
				time.Sleep(300 * time.Millisecond)
				return true
			case fast:
				time.Sleep(20 * time.Millisecond)
				return true
			}
			return false
		},
	}
	p, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	p.scanEdges(t.Context())
	pool := func(p *Proxy) []string {
		p.mu.Lock()
		defer p.mu.Unlock()
		return slices.Clone(p.edges.clean)
	}
	want := []string{fast, slow}
	for deadline := time.Now().Add(5 * time.Second); !slices.Equal(pool(p), want); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(pool(p))
		}
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	next, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := pool(next); !slices.Equal(got, want) {
		t.Fatal("the next start forgot the fastest address:", got)
	}
	next.cfg.ProbeEdge = func(_ context.Context, address string) bool { return address == slow }
	next.scanEdges(t.Context())
	for deadline := time.Now().Add(5 * time.Second); !slices.Equal(pool(next), []string{slow}); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an address that stopped working was kept:", pool(next))
		}
	}
	config.HistoryKey = "mobile"
	other, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := pool(other); len(got) != 0 {
		t.Fatal("another network reused the addresses:", got)
	}
}
