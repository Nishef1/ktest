package smartproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"time"
)

const cutCooldown = 10 * time.Minute

type recordWatch struct {
	net.Conn
	wait time.Duration
	head [5]byte
	have int
	left int
	cut  atomic.Bool
}

func (w *recordWatch) midRecord() bool { return w.have > 0 || w.left > 0 }

func (w *recordWatch) track(b []byte) {
	for len(b) > 0 {
		if w.left > 0 {
			n := min(w.left, len(b))
			w.left -= n
			b = b[n:]
			continue
		}
		n := copy(w.head[w.have:], b)
		w.have += n
		b = b[n:]
		if w.have == len(w.head) {
			w.left = int(binary.BigEndian.Uint16(w.head[3:]))
			w.have = 0
		}
	}
}

func (w *recordWatch) Read(b []byte) (int, error) {
	var deadline time.Time
	mid := w.midRecord()
	if mid {
		deadline = time.Now().Add(w.wait)
	}
	_ = w.Conn.SetReadDeadline(deadline)
	n, err := w.Conn.Read(b)
	w.track(b[:n])
	if mid && errors.Is(err, os.ErrDeadlineExceeded) {
		w.cut.Store(true)
	}
	return n, err
}

func (w *recordWatch) CloseWrite() error {
	if half, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func (p *Proxy) localRoute(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.ups {
		if u.Name == path {
			return !u.Exit && u.Takeover == nil
		}
	}
	return false
}

func (p *Proxy) observeCut(ctx context.Context, host, port, path string) {
	p.mu.Lock()
	m := p.historyLocked(host, port)
	m.cuts++
	if i := slices.Index(p.edges.clean, m.edge); i >= 0 {
		p.edges.clean = slices.Delete(p.edges.clean, i, i+1)
	}
	m.edge = ""
	if m.pooled && m.cuts <= len(cloudflareEdges) {
		p.mu.Unlock()
		p.scanEdges(ctx)
		p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: path, EarlyClose: true, Stall: true,
			Failure: KindBlackhole.String(), Err: "The network cut the download partway; the next connection uses another server address."})
		return
	}
	s := m.score(path)
	s.fails++
	s.kind = KindBlackhole
	s.cutUntil = time.Now().Add(cutCooldown)
	if m.winner == path {
		m.winner = ""
	}
	for _, u := range p.ups {
		if u.Name == path {
			u.fails++
			p.noteFailureLocked(m, u, host, KindBlackhole)
			break
		}
	}
	p.mu.Unlock()
	p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: path, EarlyClose: true, Stall: true,
		Failure: KindBlackhole.String(), Err: "The network cut the download partway; the next connection uses another route."})
}
