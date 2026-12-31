package smartproxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/cdnranges"
)

type AddressVerdict int

const (
	AddressUnknown AddressVerdict = iota
	AddressWhole
	AddressCut
	AddressDead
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
	huntWidth     = 6
	huntBudget    = 24
	huntWant      = 2
	cutEvidence   = 2

	providerCloudflare = "cloudflare"
	providerFastly     = "fastly"

	publishedName   = "api.x.com"
	publishedBudget = 3 * time.Second
)

var downloadProbes = []string{
	"https://video.twimg.com/amplify_video/2135447914809856000/vid/avc1/1280x720/zJoChtuAfZUIm4hS.mp4",
	"https://video.twimg.com/amplify_video/2135456785905459201/vid/avc1/1280x720/Jxr8BPcyKoHvvN2P.mp4",
	"https://video.twimg.com/amplify_video/2137655867394633728/vid/avc1/1280x720/gzMbUvxpnI8BIP2y.mp4?tag=16",
	"https://video.twimg.com/amplify_video/2137886310572380160/vid/avc1/1280x720/BdJilZDgfMOwfSRM.mp4",
	"https://pbs.twimg.com/media/HaPRGjdW4AAo0pU.jpg?name=orig",
}

var cloudflareServing = prefixes("104.16.0.0/13", "104.24.0.0/14", "162.159.0.0/16", "172.64.0.0/13", "188.114.96.0/20")

func VerifyAddress(ctx context.Context, address string) AddressVerdict {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return AddressUnknown
	}
	if providerOf(ip) == "" {
		return AddressUnknown
	}
	for _, target := range downloadProbes {
		if verdict := fetchThrough(ctx, address, target); verdict != AddressUnknown {
			return verdict
		}
	}
	return AddressUnknown
}

func fetchThrough(parent context.Context, address, target string) AddressVerdict {
	ctx, cancel := context.WithCancel(parent)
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
		if unreachable.Load() && parent.Err() == nil {
			return AddressDead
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
			if parent.Err() != nil {
				return AddressUnknown
			}
			return AddressCut
		}
	}
}

func providerOf(ip netip.Addr) string {
	switch {
	case isCloudflare(ip):
		return providerCloudflare
	case isFastly(ip):
		return providerFastly
	}
	return ""
}

func sampleServing(n int) []string {
	ranges := cdnranges.Current()
	out := make([]string, 0, n)
	for i := 0; len(out) < n && i < 4*n; i++ {
		prefix := cloudflareServing[i%len(cloudflareServing)]
		base := prefix.Addr().As4()
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], binary.BigEndian.Uint32(base[:])+rand.Uint32N(1<<(32-prefix.Bits())))
		if address := netip.AddrFrom4(raw).String(); raw[3] != 0 && raw[3] != 255 && ranges.Contains(providerCloudflare, address) {
			out = append(out, address)
		}
	}
	return out
}

func servedByAnyFastly(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name == "twimg.com" || strings.HasSuffix(name, ".twimg.com")
}

func (p *Proxy) goodLocked(address string, now time.Time) bool {
	return now.Before(p.wholeAddresses[address]) && !p.cutRecentlyLocked(address, now)
}

func (p *Proxy) goodCountLocked(list []string, now time.Time) int {
	n := 0
	for _, address := range list {
		if p.goodLocked(address, now) {
			n++
		}
	}
	return n
}

func (p *Proxy) knownGoodLocked(provider string) []string {
	var known []string
	for address := range p.wholeAddresses {
		if ip, err := netip.ParseAddr(address); err == nil && providerOf(ip) == provider {
			known = append(known, address)
		}
	}
	slices.Sort(known)
	return known
}

func unique(list []string) []string {
	seen := map[string]bool{}
	return slices.DeleteFunc(list, func(address string) bool {
		drop := seen[address]
		seen[address] = true
		return drop
	})
}

func (p *Proxy) poolLocked(provider string) []string {
	if provider == providerCloudflare {
		return append(slices.Clone(p.edges.clean), sampleServing(huntBudget)...)
	}
	var out []string
	for _, last := range []byte{158, 159} {
		for _, block := range fastlyBlocks {
			out = append(out, netip.AddrFrom4([4]byte{block[0], block[1], block[2], last}).String())
		}
	}
	return out
}

func (p *Proxy) candidatesLocked(name, address string, ip netip.Addr, answers []string) []string {
	out := []string{address}
	provider := providerOf(ip)
	for _, answer := range answers {
		if parsed, err := netip.ParseAddr(answer); err == nil && providerOf(parsed) == provider {
			out = append(out, answer)
		}
	}
	if provider == providerCloudflare || servedByAnyFastly(name) {
		out = append(out, p.knownGoodLocked(provider)...)
	}
	if provider == providerCloudflare {
		out = append(out, p.edges.clean...)
	} else {
		out = append(out, otherEdges(address)...)
		if servedByAnyFastly(name) {
			out = append(out, p.poolLocked(provider)...)
		}
	}
	return unique(out)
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

func (p *Proxy) fallbackLocked(candidates []string, now time.Time) string {
	if chosen := p.chooseLocked(candidates, now); chosen != "" {
		return chosen
	}
	for _, candidate := range candidates {
		if !p.cutRecentlyLocked(candidate, now) {
			return candidate
		}
	}
	return candidates[0]
}

func (p *Proxy) huntFor(name string, ip netip.Addr, candidates []string) (string, []string) {
	provider := providerOf(ip)
	if provider == providerCloudflare {
		if time.Since(p.barren[provider]) < badTTL {
			return provider, candidates
		}
		return provider, unique(append(slices.Clone(candidates), p.poolLocked(provider)...))
	}
	if servedByAnyFastly(name) {
		return provider, candidates
	}
	return candidates[0], candidates
}

func (p *Proxy) startHuntLocked(ctx context.Context, key string, list []string) {
	if p.hunting[key] {
		return
	}
	if p.hunting == nil {
		p.hunting = map[string]bool{}
	}
	p.hunting[key] = true
	go p.hunt(ctx, key, list)
}

func (p *Proxy) announceLocked() {
	if p.verdicts != nil {
		close(p.verdicts)
		p.verdicts = nil
	}
}

func (p *Proxy) published(ctx context.Context) []string {
	if p.cfg.Resolve == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, publishedBudget)
	defer cancel()
	answers, err := p.resolveAll(ctx, p.cfg.Resolve, publishedName)
	if err != nil {
		return nil
	}
	var out []string
	for _, answer := range answers {
		if ip, err := netip.ParseAddr(answer); err == nil && providerOf(ip) == providerCloudflare {
			out = append(out, answer)
		}
	}
	return out
}

func (p *Proxy) hunt(ctx context.Context, key string, list []string) {
	if key == providerCloudflare {
		list = unique(append(p.published(ctx), list...))
	}
	wave, stop := context.WithCancel(ctx)
	defer stop()
	cuts, spent := 0, 0
	rest := list
	for spent < huntBudget && wave.Err() == nil {
		var batch []string
		p.mu.Lock()
		now := time.Now()
		if good := p.goodCountLocked(list, now); good >= huntWant || good > 0 && spent >= huntBudget/2 {
			p.mu.Unlock()
			break
		}
		for len(rest) > 0 && len(batch) < min(huntWidth, huntBudget-spent) {
			address := rest[0]
			rest = rest[1:]
			if p.verifying[address] || p.goodLocked(address, now) || p.cutRecentlyLocked(address, now) {
				continue
			}
			if p.verifying == nil {
				p.verifying = map[string]bool{}
			}
			p.verifying[address] = true
			batch = append(batch, address)
		}
		p.mu.Unlock()
		if len(batch) == 0 {
			break
		}
		spent += len(batch)
		var probes sync.WaitGroup
		for _, address := range batch {
			probes.Go(func() {
				verdict := p.verify(wave, address)
				p.mu.Lock()
				defer p.mu.Unlock()
				if verdict == AddressCut {
					if cuts++; cuts == cutEvidence {
						p.cutting = time.Now().Add(cuttingTTL)
						p.changedLocked()
						p.announceLocked()
					}
				}
				if p.goodCountLocked(list, time.Now()) >= huntWant {
					stop()
				}
			})
		}
		probes.Wait()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.hunting, key)
	if ctx.Err() == nil && spent >= huntWidth && p.goodCountLocked(list, time.Now()) == 0 {
		if p.barren == nil {
			p.barren = map[string]time.Time{}
		}
		p.barren[key] = time.Now()
	}
	if (key == providerCloudflare || key == providerFastly) && ctx.Err() == nil && spent > 0 {
		if p.warmed == nil {
			p.warmed = map[string]time.Time{}
		}
		p.warmed[key] = time.Now()
		p.changedLocked()
	}
	p.announceLocked()
}

func (p *Proxy) verify(parent context.Context, address string) AddressVerdict {
	ctx, cancel := context.WithTimeout(parent, verifyLimit)
	defer cancel()
	verdict := p.cfg.VerifyAddress(ctx, address)
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.verifying, address)
	switch verdict {
	case AddressWhole:
		p.markWholeLocked(address, time.Now())
	case AddressCut, AddressDead:
		p.markCutLocked(address, time.Now())
	}
	p.announceLocked()
	return verdict
}

func (p *Proxy) Warm(ctx context.Context) {
	if p.cfg.VerifyAddress == nil || p.cfg.HistoryKey == "" || p.cfg.DestinationFamily == "ipv6" {
		return
	}
	if !p.singleFamily() && p.cfg.PreferIPv6 && p.cfg.IPv6Routable() && p.cfg.IPv6Healthy(ctx) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, provider := range []string{providerCloudflare, providerFastly} {
		if ctx.Err() != nil || p.goodCountLocked(p.knownGoodLocked(provider), now) > 0 || now.Sub(p.warmed[provider]) < badTTL {
			continue
		}
		p.startHuntLocked(ctx, provider, unique(p.poolLocked(provider)))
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
	key := ""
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
		if key == "" {
			var list []string
			key, list = p.huntFor(name, ip, candidates)
			p.startHuntLocked(context.WithoutCancel(ctx), key, list)
		}
		waiting := p.hunting[key] || slices.ContainsFunc(candidates, func(c string) bool { return p.verifying[c] })
		if !waiting {
			fallback := p.fallbackLocked(candidates, now)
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
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.fallbackLocked(p.candidatesLocked(name, address, ip, answers), time.Now())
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
		key, list := p.huntFor(name, ip, candidates)
		p.startHuntLocked(context.WithoutCancel(ctx), key, list)
	}
}

func (p *Proxy) recheckLocked(ctx context.Context, port, address string) {
	if _, ok := p.checkable(port, address); !ok || p.verifying[address] {
		return
	}
	if p.verifying == nil {
		p.verifying = map[string]bool{}
	}
	p.verifying[address] = true
	go p.verify(context.WithoutCancel(ctx), address)
}
