package egresscheck

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeUploadHealthy(t *testing.T) {
	var received atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		received.Add(n)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := UploadProbeConfig{
		Endpoint:     srv.URL,
		TotalBytes:   256 << 10,
		ChunkSize:    32 << 10,
		StallTimeout: 2 * time.Second,
		TotalTimeout: 5 * time.Second,
	}
	res := probeUploadWithClient(context.Background(), srv.Client(), cfg)
	if res.Status != UploadHealthy {
		t.Fatalf("expected UploadHealthy, got %s (%s)", res.Status, res.Detail)
	}
	if res.BytesSent != cfg.TotalBytes || received.Load() != cfg.TotalBytes {
		t.Fatalf("bytes mismatch: sent=%d received=%d want=%d", res.BytesSent, received.Load(), cfg.TotalBytes)
	}
	if UploadHealthScore(res) <= 0 {
		t.Fatalf("expected positive score for healthy upload, got %d", UploadHealthScore(res))
	}
}

func TestProbeUploadMidStreamStall(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Drain one small chunk, then simulate firewall blackhole/stall.
		buf := make([]byte, 16<<10)
		_, _ = r.Body.Read(buf)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer func() {
		close(release)
		srv.CloseClientConnections()
		srv.Close()
	}()

	started := time.Now()
	cfg := UploadProbeConfig{
		Endpoint:     srv.URL,
		TotalBytes:   4 << 20, // larger than pipe/socket buffer so writer blocks
		ChunkSize:    32 << 10,
		StallTimeout: 250 * time.Millisecond,
		TotalTimeout: 4 * time.Second,
	}
	res := probeUploadWithClient(context.Background(), srv.Client(), cfg)
	elapsed := time.Since(started)
	if res.Status != UploadStalled {
		t.Fatalf("expected UploadStalled, got %s (%s)", res.Status, res.Detail)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("stall watchdog did not fail fast: took %s", elapsed)
	}
	if UploadHealthScore(res) >= 0 {
		t.Fatalf("expected negative score for stalled upload, got %d", UploadHealthScore(res))
	}
}

func TestProbeUploadHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := UploadProbeConfig{
		Endpoint:     srv.URL,
		TotalBytes:   64 << 10,
		ChunkSize:    16 << 10,
		StallTimeout: 2 * time.Second,
		TotalTimeout: 5 * time.Second,
	}
	res := probeUploadWithClient(context.Background(), srv.Client(), cfg)
	if res.Status != UploadFailed {
		t.Fatalf("expected UploadFailed, got %s (%s)", res.Status, res.Detail)
	}
	if res.HTTPStatus != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500, got %d", res.HTTPStatus)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Socket buffers can swallow the whole body at once; the wait for the server's
// answer while they drain over a slow link is not a mid-transfer stall.
func TestProbeUploadWaitsForTheAnswerAfterTheBodyIsBuffered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers bool
		want    UploadProbeStatus
	}{
		{"slow answer", true, UploadHealthy},
		{"no answer at all", false, UploadStalled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return nil, err
				}
				var answer <-chan time.Time
				if tc.answers {
					answer = time.After(700 * time.Millisecond)
				}
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-answer:
					return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
				}
			})}
			res := probeUploadWithClient(context.Background(), client, UploadProbeConfig{
				Endpoint: "http://probe.invalid/up", TotalBytes: 128 << 10, ChunkSize: 32 << 10,
				StallTimeout: 200 * time.Millisecond, TotalTimeout: 1500 * time.Millisecond,
			})
			if res.Status != tc.want || res.BytesSent != 128<<10 {
				t.Fatalf("status=%s sent=%d (%s), want %s", res.Status, res.BytesSent, res.Detail, tc.want)
			}
		})
	}
}

// The exposed tiers stay bounded and opt-in: quick is the ~2 MiB check,
// deep is 12 MiB, and a zero config defaults to the quick tier.
func TestUploadProbeTiers(t *testing.T) {
	quick := uploadProbeConfig("127.0.0.1:1080", false)
	if quick.TotalBytes != 2<<20 || quick.SOCKS != "127.0.0.1:1080" {
		t.Fatalf("quick tier = %+v", quick)
	}
	deep := uploadProbeConfig("", true)
	if deep.TotalBytes != 12<<20 {
		t.Fatalf("deep tier = %+v", deep)
	}
	if defaults := (UploadProbeConfig{}).withDefaults(); defaults.TotalBytes != QuickUploadProbeSize {
		t.Fatalf("zero config defaults to %d bytes, want quick tier %d", defaults.TotalBytes, QuickUploadProbeSize)
	}
}
