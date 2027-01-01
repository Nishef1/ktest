package mozilla

import (
	"context"
	"net"
	"time"
)

const (
	warmEdges    = 2
	warmLife     = 20 * time.Second
	warmBurst    = 5 * time.Second
	edgeDeadline = 12 * time.Second
)

type warmEdge struct {
	conn  net.Conn
	since time.Time
}

func (r *Relay) takeWarm() net.Conn {
	r.warmMu.Lock()
	defer r.warmMu.Unlock()
	r.dropStaleLocked()
	if len(r.warm) == 0 {
		return nil
	}
	edge := r.warm[len(r.warm)-1]
	r.warm = r.warm[:len(r.warm)-1]
	return edge.conn
}

func (r *Relay) refill(ctx context.Context) {
	r.warmMu.Lock()
	now := time.Now()
	burst := now.Sub(r.lastUse) < warmBurst
	r.lastUse = now
	start := burst && !r.filling && !r.closed && len(r.warm) < warmEdges
	r.filling = r.filling || start
	r.warmMu.Unlock()
	if start {
		go r.fill(ctx)
	}
}

func (r *Relay) fill(ctx context.Context) {
	for {
		dialCtx, cancel := context.WithTimeout(ctx, edgeDeadline)
		conn, err := r.dialEdge(dialCtx)
		cancel()
		r.warmMu.Lock()
		keep := err == nil && !r.closed && len(r.warm) < warmEdges
		if keep {
			r.warm = append(r.warm, warmEdge{conn, time.Now()})
			time.AfterFunc(warmLife, r.dropStale)
		} else if err == nil {
			_ = conn.Close()
		}
		more := keep && len(r.warm) < warmEdges
		r.filling = more
		r.warmMu.Unlock()
		if !more {
			return
		}
	}
}

func (r *Relay) dropStale() {
	r.warmMu.Lock()
	defer r.warmMu.Unlock()
	r.dropStaleLocked()
}

func (r *Relay) dropStaleLocked() {
	kept := r.warm[:0]
	for _, edge := range r.warm {
		if time.Since(edge.since) < warmLife {
			kept = append(kept, edge)
		} else {
			_ = edge.conn.Close()
		}
	}
	r.warm = kept
}

func (r *Relay) closeWarm() {
	r.warmMu.Lock()
	defer r.warmMu.Unlock()
	r.closed = true
	for _, edge := range r.warm {
		_ = edge.conn.Close()
	}
	r.warm = nil
}
