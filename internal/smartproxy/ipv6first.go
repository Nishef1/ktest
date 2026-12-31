package smartproxy

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	ipv6Cooldown       = 10 * time.Minute
	ipv6Retry          = time.Minute
	ipv6NameFailures   = 3
	ipv6GlobalFailures = 12
	ipv6LookupBudget   = 1500 * time.Millisecond
	ipv6ConnectBudget  = 2 * time.Second
	ipv6Names          = 1024
)

var fastlyAnycast6 = []string{"2a04:4e42::", "2a04:4e42:200::", "2a04:4e42:400::", "2a04:4e42:600::"}

type ipv6Name struct {
	addresses []string
	expires   time.Time
	waiting   chan struct{}
	failures  int
	until     time.Time
}

type IPFamilyCounts struct {
	IPv6 int64 `json:"direct_ipv6"`
	IPv4 int64 `json:"direct_ipv4"`
}

func (p *Proxy) FamilySummary() IPFamilyCounts {
	return IPFamilyCounts{IPv6: p.directIPv6.Load(), IPv4: p.directIPv4.Load()}
}

func (p *Proxy) countFamily(address string) {
	ip := net.ParseIP(address)
	switch {
	case ip == nil || ip.IsLoopback():
	case ip.To4() != nil:
		p.directIPv4.Add(1)
	default:
		p.directIPv6.Add(1)
	}
}

func ipv6Routable() bool {
	conn, err := net.Dial("udp6", "[2a04:4e42::1]:443")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func ipv6Healthy(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, ipv6ConnectBudget)
	defer cancel()
	targets := []string{"[2606:4700::6810:84e5]:443", "[2a04:4e42::158]:443"}
	answers := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			var dialer net.Dialer
			conn, err := dialer.DialContext(ctx, "tcp6", target)
			if err == nil {
				_ = conn.Close()
			}
			answers <- err == nil
		}()
	}
	for range targets {
		if <-answers {
			return true
		}
	}
	return false
}

func anycastIPv6(name, ipv4 string) []string {
	ip, err := netip.ParseAddr(ipv4)
	if err != nil || !ip.Is4() || !isFastly(ip) || name != "twimg.com" && !strings.HasSuffix(name, ".twimg.com") {
		return nil
	}
	out := make([]string, 0, len(fastlyAnycast6))
	for _, prefix := range fastlyAnycast6 {
		out = append(out, netip.MustParseAddr(prefix+strconv.Itoa(int(ip.As4()[3]))).String())
	}
	return out
}

func (p *Proxy) ipv6NameLocked(name string) *ipv6Name {
	entry := p.ipv6Known[name]
	if entry == nil {
		if p.ipv6Known == nil || len(p.ipv6Known) >= ipv6Names {
			p.ipv6Known = map[string]*ipv6Name{}
		}
		entry = &ipv6Name{}
		p.ipv6Known[name] = entry
	}
	return entry
}

func (p *Proxy) publishedIPv6(ctx context.Context, name string) []string {
	if p.cfg.Resolve6 == nil {
		return nil
	}
	p.mu.Lock()
	entry := p.ipv6NameLocked(name)
	if time.Now().Before(entry.expires) {
		defer p.mu.Unlock()
		return entry.addresses
	}
	if waiting := entry.waiting; waiting != nil {
		p.mu.Unlock()
		select {
		case <-waiting:
		case <-ctx.Done():
			return nil
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return entry.addresses
	}
	waiting := make(chan struct{})
	entry.waiting = waiting
	p.mu.Unlock()

	lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), ipv6LookupBudget)
	answers, err := p.cfg.Resolve6(lookup, name)
	cancel()
	var out []string
	for _, answer := range answers {
		if ip := net.ParseIP(answer); ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !Bogus(ip) {
			out = append(out, ip.String())
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	entry.addresses, entry.waiting, entry.expires = out, nil, time.Now().Add(ipv6Cooldown)
	if err != nil {
		entry.expires = time.Now().Add(ipv6Retry)
	}
	close(waiting)
	return out
}

func (p *Proxy) preferIPv6(ctx context.Context, name, port, ipv4 string) string {
	if !p.cfg.PreferIPv6 || port != "443" || p.singleFamily() || ctx.Value(dnsBootstrapKey{}) == true {
		return ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	four := net.ParseIP(ipv4)
	if four == nil || four.To4() == nil || net.ParseIP(name) != nil || keptOnSystemDNS(name) || !p.cfg.IPv6Routable() {
		return ""
	}
	now := time.Now()
	p.mu.Lock()
	blocked := now.Before(p.ipv6Until) || now.Before(p.ipv6NameLocked(name).until)
	p.mu.Unlock()
	if blocked {
		return ""
	}
	candidates := anycastIPv6(name, ipv4)
	if candidates == nil {
		candidates = p.publishedIPv6(ctx, name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, address := range candidates {
		if !p.cutRecentlyLocked(address, now) {
			return address
		}
	}
	return ""
}

func (p *Proxy) noteIPv6(name, address string, worked bool) {
	ip := net.ParseIP(address)
	if !p.cfg.PreferIPv6 || ip == nil || ip.To4() != nil || ip.IsLoopback() {
		return
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	now := time.Now()
	p.mu.Lock()
	entry := p.ipv6NameLocked(name)
	if worked {
		entry.failures, p.ipv6Failures = 0, 0
		p.mu.Unlock()
		return
	}
	entry.failures++
	p.ipv6Failures++
	if entry.failures >= ipv6NameFailures {
		entry.failures, entry.until = 0, now.Add(ipv6Cooldown)
	}
	stopped := p.ipv6Failures >= ipv6GlobalFailures
	if stopped {
		p.ipv6Failures, p.ipv6Until = 0, now.Add(ipv6Cooldown)
	}
	p.mu.Unlock()
	if stopped {
		p.logf("IPv6 is not answering on this network; using IPv4 for now")
	}
}
