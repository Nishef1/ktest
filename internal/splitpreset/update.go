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
var cacheMu sync.Mutex

type cacheFile struct {
	Data string `json:"data"`
	SHA  string `json:"sha256"`
}

func LoadIranCache(dir string) error {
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
	file, err := os.Open(filepath.Join(dir, checkName))
	if err != nil {
		return state
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 1025))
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
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5h", Host: socks})
	}
	client := newIranClient(transport)
	summary, err := refreshFrom(ctx, dir, client, iranSources)
	if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		state, _ := json.Marshal(checkState{At: time.Now(), OK: err == nil})
		_ = writeAtomic(dir, checkName, state)
	}
	return summary, err
}

func AutoRefresh(ctx context.Context, dir, socks string) {
	if dir == "" || socks == "" {
		return
	}
	delay := checkDelay(readCheck(dir), time.Now())
	for ctx.Err() == nil {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		_, _ = refresh(ctx, dir, socks, false)
		delay = checkDelay(readCheck(dir), time.Now())
		if delay <= 0 {
			delay = retryInterval
		}
	}
}

// newIranClient builds the update client with a redirect guard: an HTTPS
// source must never downgrade to plain HTTP, and redirect chains are capped.
func newIranClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("Iran rules update: too many redirects")
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("Iran rules update: refusing HTTPS downgrade redirect")
			}
			return nil
		},
	}
}

func refreshFrom(ctx context.Context, dir string, client *http.Client, sources []string) (string, error) {
	const path = "surge_domainset_other.txt"
	// Fetch the checksum from every reachable source first and require
	// agreement: data and checksum from a single mirror only prove
	// integrity, not authenticity, so a lone compromised mirror must not
	// be able to substitute a hostile domain list.
	var agreedSHA, agreedSum string
	var last error
	for _, base := range sources {
		sum, err := fetchFile(ctx, client, base+path+".sha256", 512)
		if err != nil {
			last = err
			continue
		}
		fields := strings.Fields(string(sum))
		if len(fields) == 0 {
			last = errors.New("Iran rules checksum file is empty")
			continue
		}
		if agreedSHA == "" {
			agreedSHA, agreedSum = fields[0], string(sum)
		} else if fields[0] != agreedSHA {
			return "", errors.New("Iran rules sources disagree on checksum; previous rules retained")
		}
	}
	if agreedSHA == "" {
		return "", fmt.Errorf("Iran rules unchanged: %w", last)
	}
	if agreedSHA == IranSet().sha {
		return IranSet().Summary(), nil
	}
	for _, base := range sources {
		data, err := fetchFile(ctx, client, base+path, maxDataSize)
		if err != nil {
			last = err
			continue
		}
		d, err := parseDataset(string(data), agreedSum)
		if err != nil {
			last = err
			continue
		}
		raw, err := json.Marshal(cacheFile{Data: string(data), SHA: agreedSum})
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
