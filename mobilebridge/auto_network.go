package mobilebridge

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/cdnranges"
	"github.com/Nishef1/ktest/internal/edges"
	"github.com/Nishef1/ktest/internal/probe"
)

const autoEdgeBudget = 5 * time.Second

var autoEdgeMu sync.Mutex
var autoEdgeLast = map[string]time.Time{}

func cdnCacheNetwork() string {
	if currentRouteNetworkToken() == "" {
		return ""
	}
	return routeNetworkHash()
}

func autoEdgeEligible(mode, dir string) bool {
	return (mode == "balanced" || mode == "fast" || mode == "psiphon") &&
		realPrivateDirectory(dir) && cdnCacheNetwork() != ""
}

func reserveEdgeScan(network, provider string, now time.Time) bool {
	autoEdgeMu.Lock()
	defer autoEdgeMu.Unlock()
	key := network + ":" + provider
	for k, at := range autoEdgeLast {
		if now.Sub(at) >= 15*time.Minute || at.After(now) {
			delete(autoEdgeLast, k)
		}
	}
	if _, exists := autoEdgeLast[key]; exists || len(autoEdgeLast) >= 128 {
		return false
	}
	autoEdgeLast[key] = now
	return true
}

func autoPrepareNetworkEdges(parent context.Context, dir, mode string) {
	if !autoEdgeEligible(mode, dir) || parent.Err() != nil {
		return
	}
	scanMu.Lock()
	manualScan := scanState.Running
	scanMu.Unlock()
	if manualScan {
		return
	}
	network := cdnCacheNetwork()
	scanDir := filepath.Join(dir, "cdn-scans")
	cdnranges.Load(dir)
	ctx, cancel := context.WithTimeout(parent, autoEdgeBudget)
	defer cancel()
	var wg sync.WaitGroup
	for _, provider := range []string{"cloudflare", "fastly"} {
		if len(edges.LoadVerified(scanDir, provider, network, "ipv4")) > 0 ||
			!reserveEdgeScan(network, provider, time.Now()) {
			continue
		}
		wg.Add(1)
		go func(provider string) {
			defer wg.Done()
			preset, next, err := edges.ScanCandidateSourceFamily(ctx, provider, 12, "ipv4")
			if err != nil || ctx.Err() != nil {
				return
			}
			var best []edges.ScanResult
			_, _ = edges.ScanCDNStream(ctx, next, preset.URL, 2, probe.Run,
				func(ip string, result probe.Result, _, _ int) {
					if record := edges.ResultOf(ip, result); record.HTTPVerified {
						best = append(best, record)
					}
				})
			if len(best) > 0 && parent.Err() == nil && cdnCacheNetwork() == network {
				_ = edges.SaveVerified(scanDir, edges.VerifiedCache{
					Provider: provider, Network: network, Family: "ipv4", Source: preset.Source,
					VerifiedAt: time.Now().UTC(), Results: best,
				})
			}
		}(provider)
	}
	wg.Wait()
}
