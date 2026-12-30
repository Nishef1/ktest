package egresscheck

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

// UploadProbeStatus classifies the outcome of a sustained upload probe.
type UploadProbeStatus string

const (
	UploadHealthy UploadProbeStatus = "healthy"
	UploadStalled UploadProbeStatus = "stalled"
	UploadFailed  UploadProbeStatus = "failed"
)

const (
	// QuickUploadProbeSize is the bounded tier used for route verification
	// and scoring; it is large enough to cross the 6-15 packet window where
	// packet-count firewalls start dropping uploads, without slowing normal
	// startup checks (it only runs when explicitly requested).
	QuickUploadProbeSize int64 = 2 << 20
	// FullUploadProbeSize is the opt-in deep diagnostic tier.
	FullUploadProbeSize int64 = 12 << 20

	DefaultUploadProbeURL           = "https://speed.cloudflare.com/__up"
	DefaultUploadChunkSize    int64 = 64 << 10
	DefaultUploadStallTimeout       = 3 * time.Second
)

// UploadProbeConfig configures ProbeUpload. Zero fields take defaults.
type UploadProbeConfig struct {
	Endpoint     string
	TotalBytes   int64
	ChunkSize    int64
	StallTimeout time.Duration
	TotalTimeout time.Duration
	// SOCKS, when non-empty, routes the probe through that SOCKS exit so the
	// active proxy/tunnel is what gets measured. Empty means direct.
	SOCKS string
}

// UploadProbeResult is the outcome of one ProbeUpload run.
type UploadProbeResult struct {
	Status      UploadProbeStatus
	BytesSent   int64
	TargetBytes int64
	Duration    time.Duration
	BytesPerSec float64
	HTTPStatus  int
	Detail      string
}

// UploadHealthScore maps a probe result onto a route-scoring delta.
func UploadHealthScore(res UploadProbeResult) int {
	switch res.Status {
	case UploadHealthy:
		return 100
	case UploadStalled:
		return -100
	default:
		return -25
	}
}

func (cfg UploadProbeConfig) withDefaults() UploadProbeConfig {
	if cfg.Endpoint == "" {
		cfg.Endpoint = DefaultUploadProbeURL
	}
	if cfg.TotalBytes <= 0 {
		cfg.TotalBytes = QuickUploadProbeSize
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = DefaultUploadChunkSize
	}
	if cfg.ChunkSize > cfg.TotalBytes {
		cfg.ChunkSize = cfg.TotalBytes
	}
	if cfg.StallTimeout <= 0 {
		cfg.StallTimeout = DefaultUploadStallTimeout
	}
	if cfg.TotalTimeout <= 0 {
		cfg.TotalTimeout = 30 * time.Second
	}
	return cfg
}

// ProbeUpload streams incompressible random chunks to the endpoint and
// fails fast with UploadStalled if chunk progress stops for StallTimeout,
// which is how packet-count throttling firewalls present (the connection
// silently stops accepting upload data after a handful of packets).
func ProbeUpload(ctx context.Context, cfg UploadProbeConfig) UploadProbeResult {
	cfg = cfg.withDefaults()
	tr := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
		TLSHandshakeTimeout:    10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cfg.SOCKS != "" {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return smartproxy.DialVia(ctx, cfg.SOCKS, host, port, 10*time.Second)
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return probeUploadWithClient(ctx, client, cfg)
}

func probeUploadWithClient(ctx context.Context, client *http.Client, cfg UploadProbeConfig) UploadProbeResult {
	cfg = cfg.withDefaults()
	started := time.Now()
	res := UploadProbeResult{Status: UploadFailed, TargetBytes: cfg.TotalBytes}
	finish := func() UploadProbeResult {
		res.Duration = time.Since(started)
		if res.Duration > 0 {
			res.BytesPerSec = float64(res.BytesSent) / res.Duration.Seconds()
		}
		return res
	}
	if client == nil {
		res.Detail = "upload probe: nil HTTP client"
		return finish()
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.TotalTimeout)
	defer cancel()

	pr, pw := io.Pipe()
	var sent atomic.Int64
	progress := make(chan struct{}, 1)
	go func() {
		defer pw.Close()
		buf := make([]byte, cfg.ChunkSize)
		var remaining int64 = cfg.TotalBytes
		for remaining > 0 {
			n := min(cfg.ChunkSize, remaining)
			if _, err := rand.Read(buf[:n]); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			if _, err := pw.Write(buf[:n]); err != nil {
				return
			}
			sent.Add(n)
			remaining -= n
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}()

	// Per-chunk stall watchdog: once bytes are flowing, a gap longer than
	// StallTimeout means the path stopped accepting upload data. Before the
	// first chunk, allow a longer grace for dial/TLS through a tunnel. After
	// the last chunk it stops: socket buffers can hold the whole body while a
	// slow link drains them, so only TotalTimeout bounds the wait for an answer.
	var stalled atomic.Bool
	stopWatchdog := make(chan struct{})
	go func() {
		grace := max(cfg.StallTimeout, 5*time.Second)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		for {
			select {
			case <-stopWatchdog:
				return
			case <-progress:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if sent.Load() < cfg.TotalBytes {
					timer.Reset(cfg.StallTimeout)
				}
			case <-timer.C:
				stalled.Store(true)
				cancel()
				return
			}
		}
	}()
	defer close(stopWatchdog)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, pr)
	if err != nil {
		_ = pr.CloseWithError(err)
		res.Detail = fmt.Sprintf("upload probe: %v", err)
		return finish()
	}
	req.ContentLength = cfg.TotalBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	// Unblock the writer goroutine if the transport stopped reading.
	_ = pr.Close()
	res.BytesSent = sent.Load()
	if err != nil {
		switch {
		case stalled.Load():
			res.Status = UploadStalled
			res.Detail = fmt.Sprintf("upload stalled after %d of %d bytes (no progress for %s)", res.BytesSent, cfg.TotalBytes, cfg.StallTimeout)
		case res.BytesSent >= cfg.TotalBytes && errors.Is(ctx.Err(), context.DeadlineExceeded):
			res.Status = UploadStalled
			res.Detail = fmt.Sprintf("upload stalled: %d bytes handed over, no answer within the time budget", res.BytesSent)
		default:
			res.Detail = fmt.Sprintf("upload probe failed after %d of %d bytes: %v", res.BytesSent, cfg.TotalBytes, err)
		}
		return finish()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	res.HTTPStatus = resp.StatusCode
	res.BytesSent = sent.Load()
	switch {
	case resp.StatusCode == http.StatusForbidden && res.BytesSent == cfg.TotalBytes:
		res.Detail = fmt.Sprintf("endpoint answered HTTP 403 after all %d bytes were sent: it refused the request, the upload did not stall", res.BytesSent)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		res.Detail = fmt.Sprintf("upload probe HTTP %d after %d of %d bytes", resp.StatusCode, res.BytesSent, cfg.TotalBytes)
	case res.BytesSent != cfg.TotalBytes:
		res.Detail = fmt.Sprintf("upload incomplete: sent %d of %d bytes", res.BytesSent, cfg.TotalBytes)
	default:
		res.Status = UploadHealthy
		res.Detail = fmt.Sprintf("sustained upload OK: %d bytes in %s", res.BytesSent, time.Since(started).Round(time.Millisecond))
	}
	return finish()
}
