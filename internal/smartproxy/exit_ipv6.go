package smartproxy

import (
	"context"
	"net"
	"strings"
	"time"
)

const (
	exitConnectBudget   = 15 * time.Second
	exitIPv6Budget      = 2500 * time.Millisecond
	exitIPv6Cooldown    = 10 * time.Minute
	exitIPv6GiveUpAfter = 6
)

func (p *Proxy) connectBudget(u *upstreamState) time.Duration {
	if u.IPv6Exit {
		return max(p.cfg.ConnectTimeout, exitConnectBudget)
	}
	return p.cfg.ConnectTimeout
}

func (p *Proxy) exitIPv6(ctx context.Context, u *upstreamState, name, port, target string) (known, address string) {
	if !u.IPv6Exit || u.Addr == "" || port == "53" || p.singleFamily() || ctx.Value(dnsBootstrapKey{}) == true {
		return "", ""
	}
	if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
		return "", ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if ip := net.ParseIP(name); ip != nil {
		learned := p.resolved.names(ip.String(), time.Now())
		if ip.To4() == nil || len(learned) == 0 {
			return "", ""
		}
		name = learned[len(learned)-1]
	}
	if keptOnSystemDNS(name) {
		return "", ""
	}
	now := time.Now()
	p.mu.Lock()
	blocked := now.Before(p.exitIPv6Until) || now.Before(p.exitIPv6Skip[name])
	p.mu.Unlock()
	if blocked {
		return "", ""
	}
	addresses := p.publishedIPv6(ctx, name)
	if len(addresses) == 0 {
		return "", ""
	}
	return name, addresses[0]
}

func (p *Proxy) noteExitIPv6(name string, worked bool) {
	now := time.Now()
	p.mu.Lock()
	if worked {
		p.exitIPv6Failures = 0
		p.mu.Unlock()
		return
	}
	if p.exitIPv6Skip == nil || len(p.exitIPv6Skip) >= ipv6Names {
		p.exitIPv6Skip = map[string]time.Time{}
	}
	p.exitIPv6Skip[name] = now.Add(exitIPv6Cooldown)
	p.exitIPv6Failures++
	stopped := p.exitIPv6Failures >= exitIPv6GiveUpAfter
	if stopped {
		p.exitIPv6Failures, p.exitIPv6Until = 0, now.Add(exitIPv6Cooldown)
	}
	p.mu.Unlock()
	if stopped {
		p.logf("IPv6 is not answering through the exit; using IPv4 for now")
	}
}
