package splitpreset

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutoRefreshDelay(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		state checkState
		want  time.Duration
	}{
		{checkState{}, 0},
		{checkState{At: now.Add(-time.Hour), OK: true}, 23 * time.Hour},
		{checkState{At: now.Add(-time.Hour)}, 5 * time.Hour},
		{checkState{At: now.Add(-25 * time.Hour), OK: true}, 0},
		{checkState{At: now.Add(time.Hour), OK: true}, 0},
	} {
		if got := checkDelay(tc.state, now); got != tc.want {
			t.Fatalf("delay %v, want %v", got, tc.want)
		}
	}
}

func TestUnchangedIranChecksumSkipsDownload(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !strings.HasSuffix(r.URL.Path, ".sha256") {
			t.Error("unchanged list downloaded")
			http.Error(w, "unexpected download", 500)
			return
		}
		_, _ = w.Write([]byte(IranSet().sha + "  surge_domainset_other.txt"))
	}))
	defer server.Close()
	if _, err := refreshFrom(context.Background(), t.TempDir(), server.Client(), []string{server.URL + "/"}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatal("expected only one checksum request")
	}
}

func TestAutomaticIranUpdateStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	dir := t.TempDir()
	go func() {
		AutoRefresh(ctx, dir, "127.0.0.1:1")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled updater did not stop")
	}
}

func TestAutomaticIranUpdateSkipsFreshCheck(t *testing.T) {
	dir := t.TempDir()
	if err := writeAtomic(dir, checkName, []byte(`{"at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","ok":true}`)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := refresh(ctx, dir, "127.0.0.1:1", false); err != nil {
		t.Fatal("fresh check should not dial the proxy", err)
	}
}

func TestIranChecksumDisagreementRetainsPreviousRules(t *testing.T) {
	before := IranSet().sha
	mk := func(sha string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, ".sha256") {
				t.Error("dataset downloaded despite checksum disagreement")
				http.Error(w, "unexpected download", 500)
				return
			}
			_, _ = w.Write([]byte(sha + "  surge_domainset_other.txt"))
		}))
	}
	a := mk(strings.Repeat("a", 64))
	defer a.Close()
	b := mk(strings.Repeat("b", 64))
	defer b.Close()
	if _, err := refreshFrom(context.Background(), t.TempDir(), a.Client(),
		[]string{a.URL + "/", b.URL + "/"}); err == nil {
		t.Fatal("expected disagreement error")
	}
	if IranSet().sha != before {
		t.Fatal("rules changed despite disagreement")
	}
}

func TestIranClientRefusesHTTPSDowngradeRedirect(t *testing.T) {
	client := newIranClient(nil)
	req, err := http.NewRequest(http.MethodGet, "http://example.com/rules.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	viaReq, err := http.NewRequest(http.MethodGet, "https://example.com/rules.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CheckRedirect(req, []*http.Request{viaReq}); err == nil {
		t.Fatal("expected HTTPS downgrade to be refused")
	}
	httpsReq, err := http.NewRequest(http.MethodGet, "https://cdn.example.com/rules.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CheckRedirect(httpsReq, []*http.Request{viaReq}); err != nil {
		t.Fatalf("HTTPS redirect refused: %v", err)
	}
}
