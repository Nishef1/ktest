package mobilebridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/serverlist"
)

const (
	techniqueProbeTime  = 5 * time.Second
	techniqueProbeBytes = 50000
	techniqueMemory     = 500
)

var (
	techniquesMu    sync.Mutex
	techniqueProbes = []string{
		"https://speed.cloudflare.com/__down?bytes=50000",
		"https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb",
	}
	downloadProbe = downloadsThrough
)

func techniquesPath(privateDir string) string {
	return filepath.Join(privateDir, "servers", "techniques.json")
}

func loadTechniques(privateDir string) map[string]serverlist.Technique {
	techniquesMu.Lock()
	defer techniquesMu.Unlock()
	saved := map[string]serverlist.Technique{}
	if raw, err := os.ReadFile(techniquesPath(privateDir)); err == nil && json.Unmarshal(raw, &saved) != nil {
		return map[string]serverlist.Technique{}
	}
	return saved
}

func saveTechnique(privateDir, serverID string, technique serverlist.Technique) error {
	saved := loadTechniques(privateDir)
	if saved[serverID] == technique {
		return nil
	}
	if len(saved) >= techniqueMemory {
		saved = map[string]serverlist.Technique{}
	}
	saved[serverID] = technique
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	techniquesMu.Lock()
	defer techniquesMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(techniquesPath(privateDir)), 0700); err != nil {
		return err
	}
	return os.WriteFile(techniquesPath(privateDir), raw, 0600)
}

func knownTechniques(privateDir string, entries []serverlist.Entry) map[string]serverlist.Technique {
	saved := loadTechniques(privateDir)
	for _, entry := range entries {
		for _, server := range entry.Servers {
			if _, known := saved[server.ID]; !known && server.Protocol == "wireguard" {
				saved[server.ID] = serverlist.TechniqueRotate
			}
		}
	}
	return saved
}

func techniqueLadder(server serverlist.Server, shield bool, last serverlist.Technique) []serverlist.Technique {
	ladder := server.Techniques(shield)
	if server.PublicKey == warpPublicKey {
		ladder = slices.DeleteFunc(ladder, func(t serverlist.Technique) bool { return t == serverlist.TechniqueRotate })
	}
	if at := slices.Index(ladder, last); at > 0 {
		ladder = append([]serverlist.Technique{last}, slices.Delete(ladder, at, at+1)...)
	}
	return ladder
}

func startAdaptiveCore(ctx context.Context, nativeDir, privateDir string, entry serverlist.Entry, shield bool) (*serverCore, error) {
	entries := []serverlist.Entry{entry}
	if entry.Upstream != "" || len(entry.Servers) == 0 {
		return startServerCore(ctx, nativeDir, privateDir, entries, shield)
	}
	server := entry.Servers[len(entry.Servers)-1]
	ladder := techniqueLadder(server, shield, loadTechniques(privateDir)[server.ID])
	if len(ladder) < 2 {
		return startServerCore(ctx, nativeDir, privateDir, entries, shield)
	}
	for _, technique := range ladder {
		core, err := runServerCore(ctx, nativeDir, privateDir, entries, shield, map[string]serverlist.Technique{server.ID: technique})
		if err != nil {
			return nil, err
		}
		if core.reasons[server.ID] != nil {
			return core, nil
		}
		if downloadProbe(ctx, core.address(0), techniqueProbes) {
			_ = saveTechnique(privateDir, server.ID, technique)
			return core, nil
		}
		core.close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return runServerCore(ctx, nativeDir, privateDir, entries, shield, map[string]serverlist.Technique{server.ID: ladder[0]})
}

func downloadsThrough(ctx context.Context, socks string, targets []string) bool {
	ctx, cancel := context.WithTimeout(ctx, techniqueProbeTime)
	defer cancel()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	results := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				results <- false
				return
			}
			request.Header.Set("Range", "bytes=0-49999")
			response, err := client.Do(request)
			if err != nil {
				results <- false
				return
			}
			defer response.Body.Close()
			got, err := io.CopyN(io.Discard, response.Body, techniqueProbeBytes)
			results <- err == nil && got == techniqueProbeBytes
		}()
	}
	for range targets {
		if <-results {
			return true
		}
	}
	return false
}
