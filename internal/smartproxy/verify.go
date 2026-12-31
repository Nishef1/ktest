package smartproxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

type AddressVerdict int

const (
	AddressUnknown AddressVerdict = iota
	AddressWhole
	AddressCut
)

const (
	goodTTL       = 6 * time.Hour
	badTTL        = 30 * time.Minute
	cuttingTTL    = 24 * time.Hour
	verifyWait    = 4 * time.Second
	verifyLimit   = 10 * time.Second
	verifySilence = 2500 * time.Millisecond
	verifyRange   = "bytes=0-524287"
	verifyEnough  = 450000
)

var fastlyProbes = []string{
	"https://video.twimg.com/amplify_video/2135447914809856000/vid/avc1/1280x720/zJoChtuAfZUIm4hS.mp4",
	"https://video.twimg.com/amplify_video/2135456785905459201/vid/avc1/1280x720/Jxr8BPcyKoHvvN2P.mp4",
}

const cloudflareProbe = "https://speed.cloudflare.com/__down?bytes=524288"

func VerifyAddress(ctx context.Context, address string) AddressVerdict {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return AddressUnknown
	}
	switch {
	case isCloudflare(ip):
		return fetchThrough(ctx, address, cloudflareProbe)
	case isFastly(ip):
		for _, target := range fastlyProbes {
			if verdict := fetchThrough(ctx, address, target); verdict != AddressUnknown {
				return verdict
			}
		}
	}
	return AddressUnknown
}

func fetchThrough(ctx context.Context, address, target string) AddressVerdict {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return AddressUnknown
	}
	request.Header.Set("Range", verifyRange)
	var unreachable atomic.Bool
	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{ServerName: request.URL.Hostname()},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dial, stop := context.WithTimeout(ctx, verifySilence)
			defer stop()
			var dialer net.Dialer
			raw, err := dialer.DialContext(dial, "tcp", net.JoinHostPort(address, "443"))
			if err != nil {
				unreachable.Store(true)
				return nil, err
			}
			return &windscribeHelloConn{Conn: raw, send: SendNewerRecord}, nil
		},
	}
	silence := time.AfterFunc(2*verifySilence, cancel)
	defer silence.Stop()
	response, err := transport.RoundTrip(request)
	if err != nil {
		if unreachable.Load() {
			return AddressCut
		}
		return AddressUnknown
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return AddressUnknown
	}
	buffer := make([]byte, 32<<10)
	total := 0
	for {
		silence.Reset(verifySilence)
		n, err := response.Body.Read(buffer)
		total += n
		if total >= verifyEnough {
			return AddressWhole
		}
		if err == io.EOF {
			return AddressUnknown
		}
		if err != nil {
			return AddressCut
		}
	}
}

func servedByAnyFastly(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name == "twimg.com" || strings.HasSuffix(name, ".twimg.com")
}

func (p *Proxy) goodLocked(address string, now time.Time) bool {
	return now.Before(p.wholeAddresses[address]) && !p.cutRecentlyLocked(address, now)
}

func (p *Proxy) candidatesLocked(name, address string, ip netip.Addr, answers []string) []string {
	out := []string{address}
	same := isCloudflare
	if isFastly(ip) {
		same = isFastly
	}
	for _, answer := range answers {
		if parsed, err := netip.ParseAddr(answer); err == nil && same(parsed) {
			out = append(out, answer)
		}
	}
	if isCloudflare(ip) || servedByAnyFastly(name) {
		var known []string
		for other := range p.wholeAddresses {
			if parsed, err := netip.ParseAddr(other); err == nil && same(parsed) {
				known = append(known, other)
			}
		}
		slices.Sort(known)
		out = append(out, known...)
	}
	if isCloudflare(ip) {
		out = append(out, p.edges.clean...)
	}
	out = append(out, otherEdges(address)...)
	if isFastly(ip) && servedByAnyFastly(name) {
		for _, block := range fastlyBlocks {
			for _, last := range []byte{158, 159} {
				out = append(out, netip.AddrFrom4([4]byte{block[0], block[1], block[2], last}).String())
			}
		}
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(candidate string) bool {
		drop := seen[candidate]
		seen[candidate] = true
		return drop
	})
}

func (p *Proxy) chooseLocked(candidates []string, now time.Time) string {
	if p.goodLocked(candidates[0], now) {
		return candidates[0]
	}
	var good []string
	for _, candidate := range candidates {
		if p.goodLocked(candidate, now) {
			good = append(good, candidate)
		}
	}
	if len(good) == 0 {
		return ""
	}
	p.verifyTurn++
	return good[p.verifyTurn%len(good)]
}

func (p *Proxy) startVerifyLocked(ctx context.Context, candidates []string, now time.Time) {
	for _, candidate := range candidates {
		if p.verifying[candidate] || p.goodLocked(candidate, now) || p.cutRecentlyLocked(candidate, now) {
			continue
		}
		if p.verifying == nil {
			p.verifying = map[string]bool{}
		}
		p.verifying[candidate] = true
		go p.verify(context.WithoutCancel(ctx), candidate)
	}
}

func (p *Proxy) verify(ctx context.Context, address string) {
	ctx, cancel := context.WithTimeout(ctx, verifyLimit)
	defer cancel()
	verdict := p.cfg.VerifyAddress(ctx, address)
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.verifying, address)
	switch verdict {
	case AddressWhole:
		p.markWholeLocked(address, time.Now())
	case AddressCut:
		p.markCutLocked(address, time.Now())
	}
	if p.verdicts != nil {
		close(p.verdicts)
		p.verdicts = nil
	}
}

func (p *Proxy) markWholeLocked(address string, now time.Time) {
	if p.wholeAddresses == nil || len(p.wholeAddresses) >= cutMax {
		p.wholeAddresses = map[string]time.Time{}
	}
	p.wholeAddresses[address] = now.Add(goodTTL)
	delete(p.cutAddresses, address)
	p.changedLocked()
}

func (p *Proxy) markCutLocked(address string, now time.Time) {
	if p.cutAddresses == nil || len(p.cutAddresses) >= cutMax {
		p.cutAddresses = map[string]time.Time{}
	}
	p.cutAddresses[address] = now.Add(badTTL)
	delete(p.wholeAddresses, address)
	p.changedLocked()
}

func (p *Proxy) checkable(port, address string) (netip.Addr, bool) {
	if p.cfg.VerifyAddress == nil || port != "443" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !isCloudflare(ip) && !isFastly(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

func (p *Proxy) verified(ctx context.Context, name, port, address string, answers []string) string {
	ip, ok := p.checkable(port, address)
	if !ok || ctx.Value(dnsBootstrapKey{}) == true {
		return address
	}
	deadline := time.NewTimer(verifyWait)
	defer deadline.Stop()
	for {
		now := time.Now()
		p.mu.Lock()
		if !now.Before(p.cutting) {
			p.mu.Unlock()
			return address
		}
		candidates := p.candidatesLocked(name, address, ip, answers)
		if chosen := p.chooseLocked(candidates, now); chosen != "" {
			p.mu.Unlock()
			return chosen
		}
		p.startVerifyLocked(ctx, candidates, now)
		fallback, waiting := "", false
		for _, candidate := range candidates {
			waiting = waiting || p.verifying[candidate]
			if fallback == "" && !p.cutRecentlyLocked(candidate, now) {
				fallback = candidate
			}
		}
		if fallback == "" {
			fallback = address
		}
		if !waiting {
			p.mu.Unlock()
			return fallback
		}
		if p.verdicts == nil {
			p.verdicts = make(chan struct{})
		}
		verdicts := p.verdicts
		p.mu.Unlock()
		select {
		case <-verdicts:
		case <-deadline.C:
			return fallback
		case <-ctx.Done():
			return address
		}
	}
}

func (p *Proxy) verifyAround(ctx context.Context, name, port, address string) {
	ip, ok := p.checkable(port, address)
	if !ok {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	candidates := p.candidatesLocked(name, address, ip, nil)
	if p.chooseLocked(candidates, now) == "" {
		p.startVerifyLocked(ctx, candidates, now)
	}
}
