package smartproxy

import (
	"net"
	"slices"
	"sync"
	"time"
)

const (
	quicRetryAfter = 1200 * time.Millisecond
	quicMemory     = 2048
	quicRefresh    = time.Hour
)

type directFlow struct {
	mu       sync.Mutex
	conn     net.Conn
	openers  [][]byte
	at       int
	since    time.Time
	answered bool
	turned   bool
	dead     bool
	giveUp   *time.Timer
}

func newDirectFlow(openers [][]byte, at int) *directFlow {
	return &directFlow{openers: openers, at: at % len(openers)}
}

func (f *directFlow) opener() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.openers[f.at]
}

func (f *directFlow) replace(conn net.Conn, now time.Time) {
	f.mu.Lock()
	old := f.conn
	f.conn, f.since, f.dead = conn, now, false
	f.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

func (f *directFlow) stale(now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.openers) > 1 && !f.answered && now.Sub(f.since) >= quicRetryAfter
}

func (f *directFlow) advance() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = (f.at + 1) % len(f.openers)
	f.turned = true
}

func (f *directFlow) watch(after time.Duration, silent func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.giveUp = time.AfterFunc(after, func() {
		f.mu.Lock()
		quiet := f.turned && !f.answered && !f.dead
		f.mu.Unlock()
		if quiet {
			silent()
		}
	})
}

func (f *directFlow) accept(conn net.Conn, datagram []byte) (forward, first bool, at int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if conn != f.conn {
		return false, false, 0
	}
	if len(f.openers) > 1 && !f.answered {
		if len(datagram) == 0 || datagram[0]&0x80 == 0 {
			return false, false, 0
		}
		first = true
	}
	f.answered = true
	return true, first, f.at
}

func (f *directFlow) write(payload []byte, deadline time.Time) bool {
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	_ = conn.SetReadDeadline(deadline)
	_, err := conn.Write(payload)
	return err == nil
}

func (f *directFlow) lost(conn net.Conn) {
	_ = conn.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if conn == f.conn {
		f.dead = true
	}
}

func (f *directFlow) finished() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dead
}

func (f *directFlow) close() {
	f.mu.Lock()
	conn := f.conn
	f.dead = true
	if f.giveUp != nil {
		f.giveUp.Stop()
	}
	f.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (p *Proxy) directQUICAllowed(destination string) bool {
	return p.cfg.DirectQUIC && !p.cfg.NativeLocalProfile && net.ParseIP(destination) != nil &&
		p.udpCarrierAllowed(destination) && len(p.udpCandidates(destination)) == 0
}

type savedOpener struct {
	At      int       `json:"at"`
	Edge    string    `json:"edge,omitempty"`
	Updated time.Time `json:"updated"`
}

func (p *Proxy) quicKeys(destination string) []string {
	keys := []string{historyDestination(destination, "quic")}
	if names := p.resolved.names(destination, time.Now()); len(names) > 0 {
		keys = append(keys, historyDestination(siteKey(names[len(names)-1]), "quic"))
	}
	return keys
}

func (p *Proxy) quicKnown(destination string) savedOpener {
	keys := p.quicKeys(destination)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, key := range keys {
		if known, ok := p.quicWinners[key]; ok && known.At >= 0 && time.Since(known.Updated) < p.cfg.MemoryTTL {
			return known
		}
	}
	return savedOpener{}
}

func (p *Proxy) quicRoute(destination string) []string {
	alternates := quicAlternates(destination, p.resolved.names(destination, time.Now()))
	if len(alternates) == 0 {
		return nil
	}
	route := append([]string{destination}, alternates...)
	known := p.quicKnown(destination).Edge
	if i := slices.IndexFunc(route, func(a string) bool { return quicEdgeKey(a) == known }); i > 0 {
		edge := route[i]
		route = append([]string{edge}, slices.Delete(route, i, i+1)...)
	}
	return route
}

func quicEdgeKey(address string) string {
	return historyDestination(address, "quic-edge")
}

func (p *Proxy) rememberQUIC(destination string, at int, edge string) {
	if edge != "" {
		edge = quicEdgeKey(edge)
	}
	keys := p.quicKeys(destination)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.quicHeardLocked(destination)
	if edge == "" {
		p.quicCounts.Direct++
	} else {
		p.quicCounts.OtherEdge++
	}
	if p.quicWinners == nil || len(p.quicWinners) >= quicMemory {
		p.quicWinners = map[string]savedOpener{}
	}
	changed := false
	for _, key := range keys {
		known, ok := p.quicWinners[key]
		changed = changed || !ok || known.At != at || known.Edge != edge || time.Since(known.Updated) >= quicRefresh
		p.quicWinners[key] = savedOpener{At: at, Edge: edge, Updated: time.Now()}
	}
	if !changed {
		return
	}
	p.historyUpdates++
	select {
	case p.historyChanged <- struct{}{}:
	default:
	}
}
