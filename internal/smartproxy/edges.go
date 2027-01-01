package smartproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	edgeProbeHost    = "speed.cloudflare.com"
	edgeProbeBytes   = "150000"
	edgeProbeLength  = 150000
	edgeProbeRounds  = 3
	edgeProbeTimeout = 6 * time.Second
	edgeScanEvery    = time.Minute
	edgeSamples      = 40
	edgeKeep         = 6
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	cloudflareRanges = prefixes("104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18", "141.101.64.0/18",
		"162.158.0.0/15", "172.64.0.0/13", "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17")
	fastlyRanges      = prefixes("140.248.0.0/16", "146.75.0.0/16", "151.101.0.0/16", "199.232.0.0/16")
	cloudflareSamples = prefixes("104.16.0.0/16", "104.18.0.0/16", "104.21.0.0/16", "104.25.0.0/16", "188.114.96.0/22")
	cloudflareEdges   = []string{"172.64.155.209", "172.64.145.93", "162.159.137.232", "162.159.152.4", "104.16.25.14", "172.64.152.241", "172.64.154.211", "104.16.38.102"}
	fastlyBlocks      = [][3]byte{{146, 75, 0}, {151, 101, 0}, {146, 75, 48}, {199, 232, 192}, {146, 75, 112}, {199, 232, 44},
		{146, 75, 124}, {151, 101, 64}, {151, 101, 128}, {151, 101, 192}}
	cloudflarePopular = []string{"chatgpt.com", "discord.com", "medium.com", "openai.com", "www.coinbase.com", "www.patreon.com", "www.shopify.com"}
)

type edgePool struct {
	clean    []string
	scanned  time.Time
	scanning bool
}

func CloudflareAddress(ip netip.Addr) bool { return isCloudflare(ip.Unmap()) }

func CloudflareEdges() []string { return slices.Clone(cloudflareEdges) }

func isCloudflare(ip netip.Addr) bool {
	return slices.ContainsFunc(cloudflareRanges, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func isFastly(ip netip.Addr) bool {
	return slices.ContainsFunc(fastlyRanges, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func otherEdges(address string) []string {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() {
		return nil
	}
	var edges []string
	switch {
	case isCloudflare(ip):
		edges = slices.Clone(cloudflareEdges)
	case isFastly(ip):
		last := ip.As4()[3]
		for _, block := range fastlyBlocks {
			edges = append(edges, netip.AddrFrom4([4]byte{block[0], block[1], block[2], last}).String())
		}
	}
	return slices.DeleteFunc(edges, func(e string) bool { return e == address })
}

func sampleEdges(n int) []string {
	out := make([]string, 0, n)
	for i := range n {
		prefix := cloudflareSamples[i%len(cloudflareSamples)]
		ip := prefix.Addr().As4()
		spread := 32 - prefix.Bits()
		offset := rand.Uint32N(1 << spread)
		ip[2] |= byte(offset >> 8)
		ip[3] = byte(1 + offset%250)
		out = append(out, netip.AddrFrom4(ip).String())
	}
	return out
}

func probeEdge(ctx context.Context, address string) bool {
	for range edgeProbeRounds {
		if !probeEdgeOnce(ctx, address) {
			return false
		}
	}
	return true
}

func probeEdgeOnce(ctx context.Context, address string) bool {
	ctx, cancel := context.WithTimeout(ctx, edgeProbeTimeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, "443"))
	if err != nil {
		return false
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	conn := tls.Client(&windscribeHelloConn{Conn: raw, send: SendNewerRecord}, &tls.Config{ServerName: edgeProbeHost, NextProtos: []string{"http/1.1"}})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+edgeProbeHost+"/__down?bytes="+edgeProbeBytes, nil)
	if err != nil || request.Write(conn) != nil {
		return false
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	n, err := io.Copy(io.Discard, response.Body)
	return err == nil && response.StatusCode == http.StatusOK && n >= edgeProbeLength
}

func (p *Proxy) scanEdges(ctx context.Context) {
	p.mu.Lock()
	if p.edges.scanning || time.Since(p.edges.scanned) < edgeScanEvery {
		p.mu.Unlock()
		return
	}
	p.edges.scanning = true
	p.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		jobs := make(chan string)
		var workers sync.WaitGroup
		for range 6 {
			workers.Go(func() {
				for address := range jobs {
					if ctx.Err() != nil || !p.cfg.ProbeEdge(ctx, address) {
						continue
					}
					p.mu.Lock()
					p.edges.clean = append(p.edges.clean, address)
					enough := len(p.edges.clean) >= edgeKeep
					p.mu.Unlock()
					if enough {
						cancel()
					}
				}
			})
		}
		for _, address := range append(p.popularEdges(ctx), sampleEdges(edgeSamples)...) {
			jobs <- address
		}
		close(jobs)
		workers.Wait()
		p.mu.Lock()
		p.edges.scanning = false
		p.edges.scanned = time.Now()
		p.mu.Unlock()
	}()
}

func (p *Proxy) popularEdges(ctx context.Context) []string {
	if p.cfg.Resolve == nil {
		return nil
	}
	var out []string
	for _, name := range cloudflarePopular {
		addresses, err := p.cfg.Resolve(ctx, name)
		if err != nil || len(addresses) == 0 {
			continue
		}
		if ip, err := netip.ParseAddr(addresses[0]); err == nil && isCloudflare(ip) {
			out = append(out, addresses[0])
		}
	}
	return out
}

func (p *Proxy) edgeFor(ctx context.Context, name, port string, addresses []string) string {
	address := addresses[0]
	edges := otherEdges(address)
	pooled := len(edges) > 0
	if !pooled {
		if len(addresses) < 2 {
			return address
		}
		edges = addresses
	}
	p.mu.Lock()
	m := p.memoryLocked(name, port)
	if m == nil {
		m = p.historyLocked(name, port)
	}
	m.pooled = m.pooled || pooled
	now := time.Now()
	ip, err := netip.ParseAddr(address)
	cloudflare := err == nil && isCloudflare(ip)
	fastly := err == nil && isFastly(ip)
	if !p.cutRecentlyLocked(address, now) && (m.cuts == 0 || fastly && m.edge == "") {
		p.mu.Unlock()
		return address
	}
	scan := cloudflare && len(p.edges.clean) == 0
	if cloudflare && len(p.edges.clean) > 0 {
		edges = p.edges.clean
	}
	usable := func(skipCut bool) []string {
		return slices.DeleteFunc(slices.Clone(edges), func(e string) bool {
			return e == m.stalled || skipCut && p.cutRecentlyLocked(e, now)
		})
	}
	turn := m.edgeTurn
	if prefer := usable(true); len(prefer) > 0 {
		edges = prefer
		if fastly {
			turn = 0
		}
		if proven := slices.DeleteFunc(slices.Clone(prefer), func(e string) bool { return !now.Before(p.wholeAddresses[e]) }); len(proven) > 0 {
			edges = proven
		}
	} else if prefer = usable(false); len(prefer) > 0 {
		edges = prefer
	}
	if !slices.Contains(edges, m.edge) {
		m.edge = edges[turn%len(edges)]
		m.edgeTurn++
	}
	edge := m.edge
	p.mu.Unlock()
	if scan {
		p.scanEdges(context.WithoutCancel(ctx))
	}
	return edge
}
