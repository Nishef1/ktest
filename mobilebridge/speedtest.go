package mobilebridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/sockswire"
)

const (
	speedPhase   = 9 * time.Second
	speedWarmUp  = 1500 * time.Millisecond
	speedStreams = 4
	speedChunk   = 25_000_000
)

type speedReport struct {
	Running  bool    `json:"running"`
	Phase    string  `json:"phase"`
	Now      float64 `json:"now"`
	Ping     int64   `json:"ping"`
	Download float64 `json:"download"`
	Upload   float64 `json:"upload"`
	Used     int64   `json:"used"`
	Tunnel   bool    `json:"tunnel"`
	Error    string  `json:"error,omitempty"`
}

var (
	speedMu     sync.Mutex
	speedState  speedReport
	speedCancel context.CancelFunc
	speedSite   = "https://speed.cloudflare.com"
)

type countingReader struct {
	source io.Reader
	total  *atomic.Int64
}

func (c countingReader) Read(b []byte) (int, error) {
	n, err := c.source.Read(b)
	c.total.Add(int64(n))
	return n, err
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func SpeedTestStatus() string {
	speedMu.Lock()
	defer speedMu.Unlock()
	raw, err := json.Marshal(speedState)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func StopSpeedTest() {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedCancel != nil {
		speedCancel()
	}
}

func StartSpeedTest(limitMB int64) error {
	proxyMu.Lock()
	through := ""
	if activeProxy != nil && activeProxy.socks != nil {
		through = activeProxy.socks.Addr().String()
	}
	proxyMu.Unlock()
	transport := &http.Transport{DialContext: dialResolved, MaxIdleConnsPerHost: speedStreams, TLSHandshakeTimeout: 12 * time.Second}
	transport.TLSClientConfig = &tls.Config{RootCAs: connectiondns.Roots(), MinVersion: tls.VersionTLS12}
	if through != "" {
		transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return sockswire.Dial(ctx, through, host, port, 12*time.Second)
		}
	}
	return startSpeedTest(&http.Client{Transport: transport}, limitMB*1_000_000, through != "")
}

func startSpeedTest(client *http.Client, limit int64, tunnel bool) error {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedCancel != nil {
		return errors.New("a speed test is already running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	speedCancel, speedState = cancel, speedReport{Running: true, Phase: "ping", Tunnel: tunnel}
	go func() {
		err := runSpeedTest(ctx, client, limit)
		client.CloseIdleConnections()
		speedMu.Lock()
		defer speedMu.Unlock()
		stopped := errors.Is(ctx.Err(), context.Canceled)
		cancel()
		speedCancel = nil
		speedState.Running, speedState.Now = false, 0
		speedState.Phase = "done"
		if stopped {
			speedState.Phase = "stopped"
		} else if err != nil {
			speedState.Phase, speedState.Error = "failed", err.Error()
		}
	}()
	return nil
}

func updateSpeed(change func(*speedReport)) {
	speedMu.Lock()
	change(&speedState)
	speedMu.Unlock()
}

func runSpeedTest(ctx context.Context, client *http.Client, limit int64) error {
	best := time.Duration(0)
	for range 5 {
		attempt, stop := context.WithTimeout(ctx, serverTimeout)
		started := time.Now()
		_, err := speedRequest(attempt, client, http.MethodGet, "/__down?bytes=0", nil, 0, &atomic.Int64{})
		stop()
		if err != nil {
			if best == 0 {
				return errors.New("the speed test server did not answer")
			}
			break
		}
		if took := time.Since(started); best == 0 || took < best {
			best = took
		}
	}
	updateSpeed(func(r *speedReport) { r.Ping, r.Phase = max(1, best.Milliseconds()), "download" })
	down, err := measureSpeed(ctx, limit*3/4, func(ctx context.Context, total *atomic.Int64) error {
		_, err := speedRequest(ctx, client, http.MethodGet, fmt.Sprintf("/__down?bytes=%d", speedChunk), nil, 0, total)
		return err
	})
	if err != nil {
		return fmt.Errorf("the download test failed: %w", err)
	}
	updateSpeed(func(r *speedReport) { r.Download, r.Phase, r.Now = down, "upload", 0 })
	up, err := measureSpeed(ctx, limit/4, func(ctx context.Context, total *atomic.Int64) error {
		body := countingReader{source: io.LimitReader(zeros{}, speedChunk), total: total}
		_, err := speedRequest(ctx, client, http.MethodPost, "/__up", body, speedChunk, &atomic.Int64{})
		return err
	})
	if err != nil {
		return fmt.Errorf("the upload test failed: %w", err)
	}
	updateSpeed(func(r *speedReport) { r.Upload = up })
	return nil
}

func speedRequest(ctx context.Context, client *http.Client, method, path string, body io.Reader, size int64, total *atomic.Int64) (int64, error) {
	request, err := http.NewRequestWithContext(ctx, method, speedSite+path, body)
	if err != nil {
		return 0, err
	}
	if body != nil {
		request.ContentLength = size
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the speed test server answered %d", response.StatusCode)
	}
	return io.Copy(io.Discard, countingReader{source: response.Body, total: total})
}

func measureSpeed(parent context.Context, limit int64, work func(context.Context, *atomic.Int64) error) (float64, error) {
	ctx, cancel := context.WithTimeout(parent, speedPhase)
	defer cancel()
	var total atomic.Int64
	failures := make(chan error, speedStreams)
	var wg sync.WaitGroup
	for range speedStreams {
		wg.Go(func() {
			for ctx.Err() == nil {
				if err := work(ctx, &total); err != nil {
					if ctx.Err() == nil {
						failures <- err
					}
					return
				}
			}
		})
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	started, base, from := time.Now(), int64(0), time.Now()
	last, lastAt := int64(0), started
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for running := true; running; {
		select {
		case <-finished:
			running = false
		case <-ticker.C:
		}
		now, count := time.Now(), total.Load()
		if base == 0 && now.Sub(started) >= speedWarmUp {
			base, from = count, now
		}
		current := megabits(count-last, now.Sub(lastAt))
		updateSpeed(func(r *speedReport) { r.Now, r.Used = current, r.Used+count-last })
		last, lastAt = count, now
		if limit > 0 && count >= limit {
			cancel()
		}
	}
	if parent.Err() != nil {
		return 0, parent.Err()
	}
	if last == 0 {
		select {
		case err := <-failures:
			return 0, err
		default:
			return 0, errors.New("no data arrived")
		}
	}
	if last > base && lastAt.Sub(from) > 500*time.Millisecond {
		return megabits(last-base, lastAt.Sub(from)), nil
	}
	return megabits(last, lastAt.Sub(started)), nil
}

func megabits(bytes int64, took time.Duration) float64 {
	if took <= 0 {
		return 0
	}
	return float64(bytes) * 8 / 1e6 / took.Seconds()
}
