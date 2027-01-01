package mobilebridge

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/wgrelay"
)

const (
	warpPublicKey  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	relayProbeURL  = "https://speed.cloudflare.com/__down?bytes=50000"
	relayProbeTime = 5 * time.Second
)

type wireGuardRelays map[int]*wgrelay.Relay

func (relays wireGuardRelays) close() {
	for _, relay := range relays {
		relay.Close()
	}
}

func relayWireGuard(entries []serverlist.Entry, addresses map[string][]netip.Addr) ([]serverlist.Entry, wireGuardRelays, error) {
	out, relays := slices.Clone(entries), wireGuardRelays{}
	for i, entry := range out {
		if entry.Upstream != "" || len(entry.Servers) == 0 {
			continue
		}
		last := len(entry.Servers) - 1
		server := entry.Servers[last]
		if server.Protocol != "wireguard" {
			continue
		}
		address, err := netip.ParseAddr(server.Address)
		if err != nil {
			found := addresses[server.Address]
			if len(found) == 0 {
				continue
			}
			address = found[0]
		}
		if address.IsLoopback() {
			continue
		}
		relay, err := wgrelay.Start(netip.AddrPortFrom(address, uint16(server.Port)))
		if err != nil {
			relays.close()
			return nil, nil, err
		}
		relays[i] = relay
		out[i].Servers = slices.Clone(entry.Servers)
		out[i].Servers[last].Address = "127.0.0.1"
		out[i].Servers[last].Port = relay.Port()
	}
	return out, relays, nil
}

func (relays wireGuardRelays) settle(ctx context.Context, entries []serverlist.Entry, address func(int) string) {
	var waiting sync.WaitGroup
	for i, relay := range relays {
		servers := entries[i].Servers
		if servers[len(servers)-1].PublicKey == warpPublicKey {
			continue
		}
		waiting.Go(func() {
			if !downloadsThrough(ctx, address(i), relayProbeURL) {
				relay.Rotate()
			}
		})
	}
	waiting.Wait()
}

func downloadsThrough(ctx context.Context, socks, target string) bool {
	ctx, cancel := context.WithTimeout(ctx, relayProbeTime)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return err == nil
}
