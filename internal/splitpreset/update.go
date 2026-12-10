package splitpreset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const cacheName = "iran-direct-rules.json"

var updateMu sync.Mutex
var cacheMu sync.Mutex // serialize local reads and publication, not network I/O

type cacheFile struct {
	Data string `json:"data"`
	SHA  string `json:"sha256"`
}

func LoadIranCache(dir string) error {
	// Cache publication is atomic; readers must never wait for a network fetch.
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if dir == "" {
		return errors.New("Iran rules directory is empty")
	}
	file, err := os.Open(filepath.Join(dir, cacheName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 2*maxDataSize+1))
	if err != nil || len(raw) > 2*maxDataSize {
		return errors.New("invalid Iran rules cache size")
	}
	var cached cacheFile
	if err := json.Unmarshal(raw, &cached); err != nil {
		return err
	}
	d, err := parseDataset(cached.Data, cached.SHA)
	if err != nil {
		return err
	}
	current.Store(d)
	return nil
}

func fetchFile(ctx context.Context, client *http.Client, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("Iran rules download exceeds size limit")
	}
	return raw, nil
}

var iranSources = []string{
	"https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/release/",
	"https://cdn.jsdelivr.net/gh/bootmortis/iran-hosted-domains@release/",
}

const (
	successInterval = 24 * time.Hour
	retryInterval   = 6 * time.Hour
	checkName       = "iran-direct-check.json"
)

type checkState struct {
	At time.Time `json:"at"`
	OK bool      `json:"ok"`
}

func readCheck(dir string) checkState {
	var state checkState
	raw, err := os.ReadFile(filepath.Join(dir, checkName))
	if err == nil && len(raw) <= 1024 {
		_ = json.Unmarshal(raw, &state)
	}
	return state
}

func checkDelay(state checkState, now time.Time) time.Duration {
	if state.At.IsZero() || state.At.After(now) {
		return 0
	}
	interval := retryInterval
	if state.OK {
		interval = successInterval
	}
	return max(0, interval-now.Sub(state.At))
}

// CheckSummary describes the last actual check, not the upstream release date.
func CheckSummary(dir string) string {
	state := readCheck(dir)
	if state.At.IsZero() {
		return IranSet().Summary() + " | not checked yet"
	}
	result := "check failed; previous rules retained"
	if state.OK {
		result = "checked"
	}
	return IranSet().Summary() + " | " + result + " " + state.At.Local().Format("2006-01-02 15:04")
}

// RefreshIran is the explicit manual action; automatic checks use the session's
// SOCKS listener instead of relying on direct access to GitHub.
func RefreshIran(dir string) (string, error) {
	return refresh(context.Background(), dir, "", true)
}

func refresh(ctx context.Context, dir, socks string, force bool) (string, error) {
	if !updateMu.TryLock() {
		return "", errors.New("Iran rules update already running")
	}
	defer updateMu.Unlock()
	if dir == "" {
		return "", errors.New("Iran rules directory is empty")
	}
	if !force && checkDelay(readCheck(dir), time.Now()) > 0 {
		return CheckSummary(dir), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if socks != "" {
		// Never fall back to direct HTTP when the selected session cannot fetch.
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5h", Host: socks})
	}
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	summary, err := refreshFrom(ctx, dir, client, iranSources)
	if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		state, _ := json.Marshal(checkState{At: time.Now(), OK: err == nil})
		_ = writeAtomic(dir, checkName, state)
	}
	return summary, err
}

// AutoRefresh owns at most one sleeping timer per connected session.
// It checks only the small hash when unchanged; shutdown cancels network I/O.
func AutoRefresh(ctx context.Context, dir, socks string) {
	if dir == "" || socks == "" {
		return
	}
	for ctx.Err() == nil {
		delay := checkDelay(readCheck(dir), time.Now())
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		_, _ = refresh(ctx, dir, socks, false)
		// Respect persisted success/failure cadence, with a bounded fallback
		// when metadata is unavailable or another updater holds the lock.
		delay = checkDelay(readCheck(dir), time.Now())
		if delay <= 0 {
			delay = retryInterval
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func refreshFrom(ctx context.Context, dir string, client *http.Client, sources []string) (string, error) {
	const path = "surge_domainset_other.txt"
	var last error
	for _, base := range sources {
		sum, err := fetchFile(ctx, client, base+path+".sha256", 512)
		if err != nil {
			last = err
			continue
		}
		fields := strings.Fields(string(sum))
		if len(fields) > 0 && fields[0] == IranSet().sha {
			return IranSet().Summary(), nil
		}
		data, err := fetchFile(ctx, client, base+path, maxDataSize)
		if err != nil {
			last = err
			continue
		}
		d, err := parseDataset(string(data), string(sum))
		if err != nil {
			last = err
			continue
		}
		raw, err := json.Marshal(cacheFile{Data: string(data), SHA: string(sum)})
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		cacheMu.Lock()
		err = writeAtomic(dir, cacheName, raw)
		if err == nil {
			current.Store(d)
		}
		cacheMu.Unlock()
		if err != nil {
			return "", err
		}
		return d.Summary(), nil
	}
	return "", fmt.Errorf("Iran rules unchanged: %w", last)
}

func writeAtomic(dir, name string, raw []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".iran-rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}
