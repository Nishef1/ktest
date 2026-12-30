package main

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/Nishef1/ktest/internal/edges"
)

var frontEdgeProviders = []string{"cloudflare", "google", "fastly", "meta"}

const maxSavedPsiphonEdges = 30

var errNoNetworkIdentity = errors.New("this network could not be identified")

func cdnEdgeDir() string {
	if warpDir() == "" {
		return ""
	}
	return filepath.Join(warpDir(), "cdn-scans")
}

func savedCDNEdges(network, provider string) []string {
	if network == "" {
		return nil
	}
	return edges.LoadVerified(cdnEdgeDir(), provider, network)
}

func saveCDNScan(network, provider, source string, results []edges.ScanResult) error {
	if network == "" {
		return errNoNetworkIdentity
	}
	return edges.SaveVerified(cdnEdgeDir(), edges.VerifiedCache{Provider: provider, Network: network, Source: source, Results: results})
}

func frontPreferredEdges(ctx context.Context) map[string][]string {
	network := networkSignature(ctx)
	preferred := map[string][]string{}
	for _, provider := range frontEdgeProviders {
		if ips := savedCDNEdges(network, provider); len(ips) > 0 {
			preferred[provider] = ips
		}
	}
	return preferred
}

func withSavedPsiphonEdges(network string, samples []string) []string {
	saved := make([][]string, len(psiphonEdgeProviders))
	for i, provider := range psiphonEdgeProviders {
		saved[i] = savedCDNEdges(network, provider)
	}
	seen := map[string]bool{}
	var out []string
	for i := 0; len(out) < maxSavedPsiphonEdges; i++ {
		more := false
		for _, s := range saved {
			if i < len(s) {
				more = true
				if !seen[s[i]] && len(out) < maxSavedPsiphonEdges {
					seen[s[i]] = true
					out = append(out, s[i])
				}
			}
		}
		if !more {
			break
		}
	}
	for _, ip := range samples {
		if len(out) == maxPsiphonEdges {
			break
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

func withSavedCloudflareEdges(network string, candidates []string) []string {
	saved := savedCDNEdges(network, "cloudflare")
	if len(saved) == 0 {
		return candidates
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(saved)+len(candidates))
	for _, ip := range append(saved, candidates...) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}
