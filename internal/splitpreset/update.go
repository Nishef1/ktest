package splitpreset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const cacheName = "iran-direct-rules.json"

var updateMu sync.Mutex

type cacheFile struct {
	Data string `json:"data"`
	SHA  string `json:"sha256"`
}

func LoadIranCache(dir string) error {
	updateMu.Lock()
	defer updateMu.Unlock()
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

// RefreshIran is explicit, not part of the connection critical path.
func RefreshIran(dir string) (string, error) {
	updateMu.Lock()
	defer updateMu.Unlock()
	if dir == "" {
		return "", errors.New("Iran rules directory is empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 12 * time.Second}
	const path = "surge_domainset_other.txt"
	var last error
	for _, base := range []string{
		"https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/release/",
		"https://cdn.jsdelivr.net/gh/bootmortis/iran-hosted-domains@release/",
	} {
		sum, err := fetchFile(ctx, client, base+path+".sha256", 512)
		if err != nil {
			last = err
			continue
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
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
		tmp, err := os.CreateTemp(dir, ".iran-rules-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(tmp.Name())
		if _, err = tmp.Write(raw); err == nil {
			err = tmp.Sync()
		}
		if closeErr := tmp.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return "", err
		}
		if err := os.Rename(tmp.Name(), filepath.Join(dir, cacheName)); err != nil {
			return "", err
		}
		current.Store(d)
		return d.Summary(), nil
	}
	return "", fmt.Errorf("Iran rules unchanged: %w", last)
}
