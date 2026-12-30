package mobilebridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/exitnode"
	"github.com/Nishef1/ktest/internal/packetdesync"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

// ProtocolEntry describes one selectable protocol+variant in the unified
// All-Protocols ping & picker screen.
type ProtocolEntry struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Family     string `json:"family"`
	Mode       string `json:"mode"`
	Method     string `json:"method"`
	Variant    string `json:"variant,omitempty"`
	IPVersion  string `json:"ip_version"`
	TargetHost string `json:"-"`
	TargetAddr string `json:"-"`
	ProbeKind  string `json:"probe_kind"` // stun, tls, udp, kernel, tcp
	SNI        string `json:"sni,omitempty"`
	Note       string `json:"note,omitempty"`
}

// ProtocolPingResult is the result of probing one ProtocolEntry.
type ProtocolPingResult struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Family    string `json:"family"`
	Mode      string `json:"mode"`
	Method    string `json:"method"`
	Variant   string `json:"variant,omitempty"`
	IPVersion string `json:"ip_version"`
	Status    string `json:"status"` // verified, reachable, degraded, unreachable, unavailable
	RTTMS     int64  `json:"rtt_ms"` // -1 when unreachable/unavailable
	Detail    string `json:"detail"`
	Verified  bool   `json:"verified,omitempty"`
}

var (
	protoPingMu      sync.Mutex
	protoPingRunning atomic.Bool
	protoPingCancel  context.CancelFunc
	protoPingResults []ProtocolPingResult
	protoPingDone    int
	protoPingTotal   int
	protoPingErr     string
)

// allProtocolEntries defines the full unified protocol inventory shown on
// Android's All-Protocols ping & picker screen.
func allProtocolEntries() []ProtocolEntry {
	return []ProtocolEntry{
		{ID: "masque-h3-stun", Label: "MASQUE H3 · STUN", Family: "WARP", Mode: "aether", Method: "masque-h3", Variant: "udp-stun", IPVersion: "v4", TargetAddr: "162.159.198.2:8095", ProbeKind: "stun", Note: "QUIC/H3 with 2x RFC 8489 STUN opener"},
		{ID: "masque-h3-direct", Label: "MASQUE H3 · Direct", Family: "WARP", Mode: "aether", Method: "masque-h3", Variant: "direct", IPVersion: "v4", TargetAddr: "162.159.199.1:443", ProbeKind: "stun", Note: "QUIC/H3 to Cloudflare edge"},
		{ID: "masque-h3-v6", Label: "MASQUE H3 · IPv6", Family: "WARP", Mode: "aether", Method: "masque-h3", Variant: "ipv6", IPVersion: "v6", TargetAddr: "[2606:4700:103::1]:443", ProbeKind: "stun", Note: "QUIC/H3 over IPv6"},
		{ID: "masque-h2-chatgpt", Label: "MASQUE H2 · chatgpt.com", Family: "WARP", Mode: "aether", Method: "masque-h2", Variant: "chatgpt.com", IPVersion: "v4", TargetAddr: "162.159.198.2:443", ProbeKind: "tls", SNI: "chatgpt.com", Note: "TCP H2 with whitelisted IPv4 SNI"},
		{ID: "masque-h2-chess", Label: "MASQUE H2 · chess.com", Family: "WARP", Mode: "aether", Method: "masque-h2", Variant: "www.chess.com", IPVersion: "v4", TargetAddr: "162.159.198.2:443", ProbeKind: "tls", SNI: "www.chess.com", Note: "TCP H2 with whitelisted IPv4 SNI"},
		{ID: "masque-h2-cfins", Label: "MASQUE H2 · cfinsights", Family: "WARP", Mode: "aether", Method: "masque-h2", Variant: "cloudflareinsights.com", IPVersion: "v4", TargetAddr: "162.159.198.2:443", ProbeKind: "tls", SNI: "cloudflareinsights.com", Note: "TCP H2 with whitelisted IPv4 SNI"},
		{ID: "masque-h2-v6", Label: "MASQUE H2 · IPv6", Family: "WARP", Mode: "aether", Method: "masque-h2", Variant: "ipv6", IPVersion: "v6", TargetAddr: "[2606:4700:103::2]:443", ProbeKind: "tls", SNI: tlsshape.DefaultSNI, Note: "TCP H2 over IPv6"},
		{ID: "wireguard-v4", Label: "WireGuard · IPv4", Family: "WARP", Mode: "aether", Method: "wireguard", Variant: "balanced", IPVersion: "v4", TargetAddr: "188.114.97.44:2408", ProbeKind: "udp", Note: "WARP WireGuard with balanced noise"},
		{ID: "wireguard-v6", Label: "WireGuard · IPv6", Family: "WARP", Mode: "aether", Method: "wireguard", Variant: "ipv6", IPVersion: "v6", TargetAddr: "[2606:4700:d0::a29f:c001]:2408", ProbeKind: "udp", Note: "WARP WireGuard over IPv6"},
		{ID: "gool-h3", Label: "Gool · HTTP/3", Family: "Gool", Mode: "aether", Method: "gool-h3", Variant: "nat64", IPVersion: "v4", TargetAddr: "162.159.198.1:4500", ProbeKind: "stun", Note: "Nested WARP over H3 (foreign exit)"},
		{ID: "gool-h2", Label: "Gool · HTTP/2", Family: "Gool", Mode: "aether", Method: "gool-h2", Variant: "nat64", IPVersion: "v4", TargetAddr: "162.159.198.1:443", ProbeKind: "tls", SNI: tlsshape.DefaultSNI, Note: "Nested WARP over H2 (foreign exit)"},
		{ID: "mim-h3", Label: "MASQUE-in-MASQUE · H3", Family: "WARP", Mode: "aether", Method: "mim-h3", Variant: "nested", IPVersion: "v4", TargetAddr: "162.159.198.2:8443", ProbeKind: "stun", Note: "Double MASQUE over H3"},
		{ID: "mim-h2", Label: "MASQUE-in-MASQUE · H2", Family: "WARP", Mode: "aether", Method: "mim-h2", Variant: "nested", IPVersion: "v4", TargetAddr: "162.159.198.2:8443", ProbeKind: "tls", SNI: tlsshape.DefaultSNI, Note: "Double MASQUE over H2"},
		{ID: "wiw", Label: "WARP-in-WARP (Classic)", Family: "Gool", Mode: "aether", Method: "wiw", Variant: "classic", IPVersion: "v4", TargetAddr: "162.159.192.1:2408", ProbeKind: "udp", Note: "Classic nested WireGuard"},
		{ID: "psiphon-warp", Label: "Psiphon · via WARP", Family: "Psiphon", Mode: "psiphon", Method: "psiphon-warp", Variant: "chain", IPVersion: "v4", TargetAddr: "162.159.198.2:443", ProbeKind: "tls", SNI: tlsshape.DefaultSNI, Note: "Foreign exit chained inside WARP"},
		{ID: "psiphon-cdn", Label: "Psiphon · CDN Fronting", Family: "Psiphon", Mode: "psiphon", Method: "psiphon-cdn", Variant: "cdn", IPVersion: "v4", TargetAddr: "1.1.1.1:443", ProbeKind: "tcp", Note: "Standalone Psiphon over CDN"},
		{ID: "tor-warp", Label: "Tor · via WARP", Family: "Tor", Mode: "tor", Method: "tor-warp", Variant: "chain", IPVersion: "v4", TargetAddr: "162.159.198.2:443", ProbeKind: "tls", SNI: tlsshape.DefaultSNI, Note: "Tor circuit chained inside WARP"},
		{ID: "lantern-auto", Label: "Lantern · Auto", Family: "Lantern", Mode: "lantern", Method: "auto", Variant: "radiance", IPVersion: "v4", TargetAddr: "1.1.1.1:443", ProbeKind: "tcp", Note: "Requires packaged liblantern.so"},
		{ID: "mozilla-auto", Label: "Mozilla · Firefox VPN", Family: "Mozilla", Mode: "mozilla", Method: "auto", Variant: "firefox-utls", IPVersion: "v4", TargetAddr: "muc139.m1.fastly-masque.net:2499", ProbeKind: "tls", SNI: "muc139.m1.fastly-masque.net", Note: "Requires free Firefox account"},
		{ID: "balanced", Label: "Balanced (Multi-route)", Family: "Smart", Mode: "balanced", Method: "auto", Variant: "auto", IPVersion: "v4", TargetAddr: "142.251.151.119:443", ProbeKind: "tls", SNI: "www.google.com", Note: "Direct anti-DPI + foreign exit fallback"},
		{ID: "fast", Label: "Fast (Anti-DPI)", Family: "Smart", Mode: "fast", Method: "auto", Variant: "auto", IPVersion: "v4", TargetAddr: "142.251.151.119:443", ProbeKind: "tls", SNI: "www.google.com", Note: "Fast local desync for SNI-blocked sites"},
		{ID: "sni-spoof", Label: "SNI Spoof (Decoy222)", Family: "Local", Mode: "sni-spoof", Method: "chatgpt.com", Variant: "decoy", IPVersion: "v4", TargetAddr: "188.114.99.0:443", ProbeKind: "kernel", SNI: "chatgpt.com", Note: "Linux/Android kernel >= 4.19 only"},
	}
}

// ProtocolPingCatalog returns the full unified list of protocols & variants as JSON.
func ProtocolPingCatalog() string {
	entries := allProtocolEntries()
	raw, err := json.Marshal(struct {
		Entries []ProtocolEntry `json:"entries"`
	}{Entries: entries})
	if err != nil {
		return `{"entries":[]}`
	}
	return string(raw)
}

// ProtocolPingStatus returns live progress and sorted partial results while
// PingAllProtocols runs, or the completed snapshot once finished.
func ProtocolPingStatus() string {
	protoPingMu.Lock()
	copied := append([]ProtocolPingResult(nil), protoPingResults...)
	snap := struct {
		Running bool                 `json:"running"`
		Done    int                  `json:"done"`
		Total   int                  `json:"total"`
		Error   string               `json:"error,omitempty"`
		Results []ProtocolPingResult `json:"results"`
	}{
		Running: protoPingRunning.Load(),
		Done:    protoPingDone,
		Total:   protoPingTotal,
		Error:   protoPingErr,
		Results: copied,
	}
	protoPingMu.Unlock()
	raw, err := json.Marshal(snap)
	if err != nil {
		return `{"running":false,"results":[]}`
	}
	return string(raw)
}

// CancelProtocolPing cancels any in-flight concurrent protocol ping run.
func CancelProtocolPing() {
	protoPingMu.Lock()
	cancel := protoPingCancel
	protoPingMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// PingAllProtocols concurrently probes every entry in allProtocolEntries and
// returns the sorted JSON result snapshot. Safe for gomobile.
func PingAllProtocols(privateDir string) (string, error) {
	if !protoPingRunning.CompareAndSwap(false, true) {
		return ProtocolPingStatus(), nil
	}
	setAutoConnectStoreDir(privateDir)
	entries := allProtocolEntries()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)

	protoPingMu.Lock()
	protoPingCancel = cancel
	protoPingDone = 0
	protoPingTotal = len(entries)
	protoPingErr = ""
	protoPingResults = make([]ProtocolPingResult, 0, len(entries))
	protoPingMu.Unlock()

	defer func() {
		cancel()
		protoPingMu.Lock()
		protoPingCancel = nil
		protoPingMu.Unlock()
		protoPingRunning.Store(false)
	}()

	hasIPv6 := currentOuterIPv6() == 2
	netToken := currentRouteNetworkToken()
	verifiedWinner := ""
	if cached, ok := activeAutoStore().GetWinner(netToken); ok {
		verifiedWinner = cached.Recipe.Method
	}

	results := pingEntriesConcurrent(ctx, entries, 6, hasIPv6, verifiedWinner, defaultProtocolProbe, func(r ProtocolPingResult) {
		protoPingMu.Lock()
		protoPingDone++
		protoPingResults = append(protoPingResults, r)
		sortProtocolPingResults(protoPingResults)
		protoPingMu.Unlock()
	})
	protoPingMu.Lock()
	protoPingResults = results
	protoPingDone = len(results)
	protoPingMu.Unlock()

	return ProtocolPingStatus(), nil
}

func sortProtocolPingResults(list []ProtocolPingResult) {
	rank := func(s string) int {
		switch s {
		case "verified":
			return 0
		case "reachable":
			return 1
		case "degraded":
			return 2
		case "unreachable":
			return 3
		default:
			return 4
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := rank(list[i].Status), rank(list[j].Status)
		if ri != rj {
			return ri < rj
		}
		if list[i].RTTMS >= 0 && list[j].RTTMS >= 0 && list[i].RTTMS != list[j].RTTMS {
			return list[i].RTTMS < list[j].RTTMS
		}
		return list[i].Label < list[j].Label
	})
}

func pingEntriesConcurrent(
	ctx context.Context,
	entries []ProtocolEntry,
	maxConcurrent int,
	hasIPv6 bool,
	verifiedMethod string,
	probeFn func(context.Context, ProtocolEntry) ProtocolPingResult,
	onEach func(ProtocolPingResult),
) []ProtocolPingResult {
	if maxConcurrent <= 0 {
		maxConcurrent = 4
	}
	sem := make(chan struct{}, maxConcurrent)
	out := make([]ProtocolPingResult, len(entries))
	var wg sync.WaitGroup
	for i, entry := range entries {
		wg.Add(1)
		go func(idx int, e ProtocolEntry) {
			defer wg.Done()
			var res ProtocolPingResult
			if e.IPVersion == "v6" && !hasIPv6 {
				res = baseResult(e, "unavailable", -1, "No IPv6 route on this network")
			} else if e.ProbeKind == "kernel" && runtime.GOOS == "linux" && !packetdesync.ZeroCopySupported() {
				res = baseResult(e, "unavailable", -1, "Requires Android/Linux kernel >= 4.19")
			} else {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					res = baseResult(e, "unreachable", -1, "Canceled")
					out[idx] = res
					if onEach != nil {
						onEach(res)
					}
					return
				}
				res = probeFn(ctx, e)
				<-sem
			}
			if verifiedMethod != "" && e.Method == verifiedMethod && res.Status == "reachable" {
				res.Status = "verified"
				res.Verified = true
				res.Detail = "Verified HTTPS winner · " + res.Detail
			}
			out[idx] = res
			if onEach != nil {
				onEach(res)
			}
		}(i, entry)
	}
	wg.Wait()
	sortProtocolPingResults(out)
	return out
}

func baseResult(e ProtocolEntry, status string, rtt int64, detail string) ProtocolPingResult {
	return ProtocolPingResult{
		ID: e.ID, Label: e.Label, Family: e.Family, Mode: e.Mode,
		Method: e.Method, Variant: e.Variant, IPVersion: e.IPVersion,
		Status: status, RTTMS: rtt, Detail: detail,
	}
}

func defaultProtocolProbe(parent context.Context, e ProtocolEntry) ProtocolPingResult {
	ctx, cancel := context.WithTimeout(parent, 3500*time.Millisecond)
	defer cancel()
	start := time.Now()

	switch e.ProbeKind {
	case "stun":
		addr, err := net.ResolveUDPAddr("udp", e.TargetAddr)
		if err != nil {
			return baseResult(e, "unreachable", -1, err.Error())
		}
		conn, err := net.ListenUDP("udp", nil)
		if err != nil {
			return baseResult(e, "unreachable", -1, err.Error())
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		if err := exitnode.SendSTUNOpener(conn, addr, exitnode.STUNOpenerConfig{Enabled: true, STUNCount: 1, FakeQUICv2: true}); err != nil {
			return baseResult(e, "unreachable", -1, "UDP send failed")
		}
		// Any UDP reply (e.g. QUIC Version Negotiation) confirms live bidirectional UDP.
		var buf [1500]byte
		n, _, rerr := conn.ReadFrom(buf[:])
		rtt := time.Since(start).Milliseconds()
		if rerr == nil && n > 0 {
			return baseResult(e, "reachable", rtt, fmt.Sprintf("STUN/QUIC reply · %d ms", rtt))
		}
		return baseResult(e, "degraded", -1, "No UDP reply (may still connect with full scan)")

	case "udp":
		d := net.Dialer{Timeout: 2500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "udp", e.TargetAddr)
		if err != nil {
			return baseResult(e, "unreachable", -1, "UDP dial failed")
		}
		_ = conn.Close()
		rtt := time.Since(start).Milliseconds()
		return baseResult(e, "degraded", rtt, "UDP socket ready (connect to verify)")

	case "tls", "kernel":
		d := net.Dialer{Timeout: 3 * time.Second}
		raw, err := d.DialContext(ctx, "tcp", e.TargetAddr)
		if err != nil {
			return baseResult(e, "unreachable", -1, "TCP blocked or timed out")
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		tconn := tls.Client(raw, &tls.Config{ServerName: e.SNI, InsecureSkipVerify: true})
		if err := tconn.HandshakeContext(ctx); err != nil {
			return baseResult(e, "unreachable", -1, "TLS reset or blocked")
		}
		rtt := time.Since(start).Milliseconds()
		note := fmt.Sprintf("TLS OK · %d ms", rtt)
		if e.ProbeKind == "kernel" {
			note = fmt.Sprintf("Edge TLS OK · %d ms (kernel >= 4.19)", rtt)
		}
		return baseResult(e, "reachable", rtt, note)

	default: // tcp
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", e.TargetAddr)
		if err != nil {
			return baseResult(e, "unreachable", -1, "TCP timeout")
		}
		_ = conn.Close()
		rtt := time.Since(start).Milliseconds()
		return baseResult(e, "reachable", rtt, fmt.Sprintf("TCP OK · %d ms", rtt))
	}
}
