package smartproxy

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func verifyingProxy(t *testing.T, history string, good ...string) (*Proxy, func() int) {
	t.Helper()
	var mu sync.Mutex
	asked := 0
	p, err := New(Config{Upstreams: PlainUpstreams(), HistoryFile: history, HistoryKey: "line",
		VerifyAddress: func(_ context.Context, address string) AddressVerdict {
			mu.Lock()
			asked++
			mu.Unlock()
			for _, g := range good {
				if g == address {
					return AddressWhole
				}
			}
			return AddressCut
		}})
	if err != nil {
		t.Fatal(err)
	}
	return p, func() int {
		mu.Lock()
		defer mu.Unlock()
		return asked
	}
}

func TestNothingIsCheckedUntilTheNetworkCuts(t *testing.T) {
	p, asked := verifyingProxy(t, "", "162.159.140.229")
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", nil)
	if got != "172.66.0.227" || asked() != 0 {
		t.Fatalf("%s after %d checks", got, asked())
	}
}

func TestACutNetworkUsesAnAddressThatCarriesTheWholeDownload(t *testing.T) {
	history := filepath.Join(t.TempDir(), "routes.json")
	p, _ := verifyingProxy(t, history, "146.75.48.159", "162.159.137.232")
	p.observeCut(context.Background(), "example.net", "443", "plain: no cutting", "151.101.240.159")
	ask := func(q *Proxy, name, address string) string {
		return q.verified(context.Background(), name, "443", address, nil)
	}
	if got := ask(p, "pbs.twimg.com", "151.101.240.159"); got != "146.75.48.159" {
		t.Fatalf("fastly %s", got)
	}
	if got := ask(p, "video.twimg.com", "146.75.120.158"); got != "146.75.48.159" {
		t.Fatalf("a good address was not shared with video: %s", got)
	}
	if got := ask(p, "api.x.com", "172.66.0.227"); got != "162.159.137.232" {
		t.Fatalf("cloudflare %s", got)
	}
	if got := ask(p, "api.x.com", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("a server outside the CDNs was replaced with %s", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		busy := len(p.verifying)
		p.mu.Unlock()
		if busy == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("checks never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	again, asked := verifyingProxy(t, history)
	if got := ask(again, "abs.twimg.com", "151.101.0.159"); got != "146.75.48.159" || asked() != 0 {
		t.Fatalf("after a restart %s with %d checks", got, asked())
	}
}

func TestOtherAnswersForTheNameAreTried(t *testing.T) {
	p, _ := verifyingProxy(t, "", "162.159.140.229")
	p.observeCut(context.Background(), "api.x.com", "443", "plain: no cutting", "172.66.0.227")
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", []string{"172.66.0.227", "162.159.140.229"})
	if got != "162.159.140.229" {
		t.Fatalf("chose %s", got)
	}
}

func TestAVerifiedAddressIsRecheckedBeforeItIsBlamed(t *testing.T) {
	p, _ := verifyingProxy(t, "", "146.75.48.159")
	p.noteWhole("146.75.48.159")
	p.observeCut(context.Background(), "pbs.twimg.com", "443", "plain: no cutting", "146.75.48.159")
	if got := p.verified(context.Background(), "pbs.twimg.com", "443", "151.101.240.159", nil); got != "146.75.48.159" {
		t.Fatalf("chose %s", got)
	}
}
