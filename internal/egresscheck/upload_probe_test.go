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
