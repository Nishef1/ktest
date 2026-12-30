package smartproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	searchAfter    = 3
	searchCooldown = 10 * time.Minute
	searchTimeout  = time.Minute
	searchBudget   = 48
	searchWidth    = 4
	searchKeep     = 2
	searchProof    = 3
	shapeTimeout   = 5 * time.Second
	learnedLimit   = 6
	learnedPrefix  = "self: found "
)

var errAddressUnreachable = errors.New("the address does not accept connections")

type shapeSearch struct {
	running bool
	tried   map[string]time.Time
	learned []string
}

func probeShape(ctx context.Context, host, address string, shape Shape) error {
	ctx, cancel := context.WithTimeout(ctx, shapeTimeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("%w: %v", errAddressUnreachable, err)
	}
	defer raw.Close()
	conn := tls.Client(&windscribeHelloConn{Conn: raw, send: shape.send}, &tls.Config{ServerName: host, NextProtos: []string{"h2", "http/1.1"}})
	return conn.HandshakeContext(ctx)
}

func learnedUpstream(shape Shape) Upstream {
	return Upstream{Name: learnedPrefix + shape.String(), LocalDNS: true, Rank: 1, Family: FamilyShape, Send: shape.send}
}

func (p *Proxy) learn(shape Shape) bool {
	text := shape.String()
	p.mu.Lock()
	full := len(p.search.learned) >= learnedLimit || slices.Contains(p.search.learned, text)
	p.mu.Unlock()
	if full || p.Add(learnedUpstream(shape)) != nil {
		return false
	}
	p.mu.Lock()
	p.search.learned = append(p.search.learned, text)
	p.mu.Unlock()
	return true
}

func (p *Proxy) searchWanted(host, port string) bool {
	if port != "443" || net.ParseIP(host) != nil || p.cfg.NativeLocalProfile || p.cfg.Resolve == nil || p.singleFamily() || p.exitOnly(host) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	site := siteKey(host)
	if p.search.running || time.Since(p.search.tried[site]) < searchCooldown {
		return false
	}
	if p.search.tried == nil {
		p.search.tried = map[string]time.Time{}
	}
	p.search.running, p.search.tried[site] = true, time.Now()
	return true
}

func (p *Proxy) startSearch(parent context.Context, host, port string) {
	if !p.searchWanted(host, port) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), searchTimeout)
		defer cancel()
		defer func() {
			p.mu.Lock()
			p.search.running = false
			p.mu.Unlock()
		}()
		p.runSearch(ctx, host, port)
	}()
}

func (p *Proxy) runSearch(ctx context.Context, host, port string) {
	ips, err := p.resolveAll(ctx, p.cfg.Resolve, host)
	if err != nil || len(ips) == 0 {
		p.logf("%s: no trusted address, so there is nothing to search", host)
		return
	}
	address := net.JoinHostPort(ips[0], port)
	plain := p.cfg.ProbeShape(ctx, host, address, Shape{})
	if plain == nil {
		return
	}
	if errors.Is(plain, errAddressUnreachable) {
		p.logf("%s: the address itself is blocked; changing the handshake cannot open it", host)
		return
	}
	p.logf("%s: the filter stops the handshake; searching for a new way through", host)
	queue := seedShapes()
	var found []Shape
	seen := map[string]bool{"": true}
	for tested := 0; tested < searchBudget && len(found) < searchKeep && ctx.Err() == nil; {
		var batch []Shape
		for len(batch) < searchWidth && tested < searchBudget {
			var next Shape
			if len(queue) > 0 {
				next, queue = queue[0], queue[1:]
			} else {
				parents := append(seedShapes(), found...)
				next = parents[(tested*7+len(batch))%len(parents)].mutate()
			}
			tested++
			if text := next.String(); !seen[text] {
				seen[text] = true
				batch = append(batch, next)
			}
		}
		passed := make([]bool, len(batch))
		var workers sync.WaitGroup
		for i, shape := range batch {
			workers.Go(func() {
				for range searchProof {
					if p.cfg.ProbeShape(ctx, host, address, shape) != nil {
						return
					}
				}
				passed[i] = true
			})
		}
		workers.Wait()
		for i, shape := range batch {
			if passed[i] && len(found) < searchKeep && p.learn(shape) {
				found = append(found, shape)
				p.logf("%s: found a new way through (%s)", host, shape)
			}
		}
	}
	if len(found) == 0 {
		p.logf("%s: no handshake change got through", host)
		return
	}
	p.mu.Lock()
	m := p.historyLocked(host, port)
	m.winner = learnedPrefix + found[0].String()
	m.updated = time.Now()
	p.historyUpdates++
	p.mu.Unlock()
	select {
	case p.historyChanged <- struct{}{}:
	default:
	}
}
