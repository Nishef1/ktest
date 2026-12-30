package main

import (
	"context"
	"strings"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

const maxPsiphonEdges = 40

var psiphonEdgeProviders = []string{"akamai", "cloudflare", "fastly", "cloudfront"}

func carrierSourceUpstreams(ups []smartproxy.Upstream) []smartproxy.Upstream {
	var out []smartproxy.Upstream
	for _, u := range ups {
		if !u.Exit && u.Takeover == nil && (u.LocalBypass || (u.Addr == "" && u.Dial == nil)) {
			out = append(out, u)
		}
	}
	return out
}

func newCarrierSource(ups []smartproxy.Upstream, cfg smartproxy.Config) (*smartproxy.Proxy, error) {
	ups = carrierSourceUpstreams(ups)
	if len(ups) == 0 {
		return nil, nil
	}
	return smartproxy.New(smartproxy.Config{Upstreams: ups, Stagger: cfg.Stagger, FirstByteTimeout: cfg.FirstByteTimeout,
		HistoryFile: cfg.HistoryFile, HistoryKey: cfg.HistoryKey, Logf: cfg.Logf})
}

func carriesExit(p aetherProfile) bool {
	return (p.Psiphon() || p.Has("--tor-only")) && !p.Has("--upstream")
}

func withCarrier(args []string, carrier string) ([]string, error) {
	return aether.BindLocalCarrier(append(append([]string(nil), args...), "--upstream", aether.LocalCarrierURL), carrier)
}

func withPsiphonEdges(args []string, p aetherProfile, edges []string) []string {
	if !p.Psiphon() || p.Has("--psiphon-cdn-ips") || len(edges) == 0 {
		return args
	}
	return append(append([]string(nil), args...), "--psiphon-cdn-ips", strings.Join(edges, ","))
}

func supportedPsiphonEdges(ctx context.Context, bin string) []string {
	edges := withSavedPsiphonEdges(networkSignature(ctx), nil)
	if len(edges) == 0 {
		return nil
	}
	probe := aetherProfile{Label: "Psiphon edges", Args: []string{"--psiphon-only", "--psiphon-cdn-ips", edges[0]}}
	if ok, err := aether.InspectProfiles(ctx, bin, []aetherProfile{probe}); err != nil || len(ok) == 0 {
		return nil
	}
	return edges
}
