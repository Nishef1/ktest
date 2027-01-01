package smartproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type relayResult struct {
	up, down           int64
	downErr            error
	remoteFirst        bool
	elapsed            time.Duration
	stalled, recovered bool
}

type stallWatch struct {
	after   time.Duration
	onStall func()
}

type countedReader struct {
	r          io.Reader
	n          *atomic.Int64
	first      *atomic.Int64
	firstReady chan struct{}
	last       *atomic.Int64
	also       *atomic.Int64
}

func (c countedReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		if c.n != nil {
			c.n.Add(int64(n))
		}
		if c.first == nil && c.last == nil && c.also == nil {
			return n, err
		}
		now := time.Now().UnixNano()
		if c.first != nil && c.first.CompareAndSwap(0, now) && c.firstReady != nil {
			close(c.firstReady)
		}
		if c.last != nil {
			c.last.Store(now)
		}
		if c.also != nil {
			c.also.Store(now)
		}
	}
	return n, err
}

const maxCoreActivityEntries = 512

type coreTraffic struct {
	up, down, failed atomic.Int64
	created          int64
}

var coreTrafficMu sync.Mutex
var coreTrafficByAddr = map[string]*coreTraffic{}

func trafficFor(c net.Conn) *coreTraffic {
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil || !addr.IP.IsLoopback() {
		return nil
	}
	return trafficAt(addr.AddrPort().String())
}

func trafficAt(key string) *coreTraffic {
	coreTrafficMu.Lock()
	defer coreTrafficMu.Unlock()
	if v := coreTrafficByAddr[key]; v != nil {
		return v
	}
	if len(coreTrafficByAddr) >= maxCoreActivityEntries {
		var oldestKey string
		var oldest int64
		for k, v := range coreTrafficByAddr {
			last := max(v.created, v.up.Load(), v.down.Load(), v.failed.Load())
			if oldestKey == "" || last < oldest {
				oldestKey, oldest = k, last
			}
		}
		delete(coreTrafficByAddr, oldestKey)
	}
	v := &coreTraffic{created: time.Now().UnixNano()}
	coreTrafficByAddr[key] = v
	return v
}

func coreActivityFor(c net.Conn) *atomic.Int64 {
	if v := trafficFor(c); v != nil {
		return &v.down
	}
	return nil
}

func coreSentFor(c net.Conn) *atomic.Int64 {
	if v := trafficFor(c); v != nil {
		return &v.up
	}
	return nil
}

func noteCoreFailure(addr string) {
	if ap, err := netip.ParseAddrPort(addr); err == nil && ap.Addr().IsLoopback() {
		trafficAt(ap.String()).failed.Store(time.Now().UnixNano())
	}
}

func lastActivity(addr string, pick func(*coreTraffic) *atomic.Int64) time.Time {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		addr = ap.String()
	}
	coreTrafficMu.Lock()
	v := coreTrafficByAddr[addr]
	coreTrafficMu.Unlock()
	if v != nil {
		if ns := pick(v).Load(); ns != 0 {
			return time.Unix(0, ns)
		}
	}
	return time.Time{}
}

func LastCoreDownstream(addr string) time.Time {
	return lastActivity(addr, func(v *coreTraffic) *atomic.Int64 { return &v.down })
}

func LastCoreUpstream(addr string) time.Time {
	return lastActivity(addr, func(v *coreTraffic) *atomic.Int64 { return &v.up })
}

func LastCoreFailure(addr string) time.Time {
	return lastActivity(addr, func(v *coreTraffic) *atomic.Int64 { return &v.failed })
}

func pipe(a, b net.Conn) relayResult { return pipeWatch(a, b, nil) }

func pipeWatch(a, b net.Conn, w *stallWatch) relayResult {
	type copied struct {
		down    bool
		n       int64
		err     error
		elapsed time.Duration
	}
	done := make(chan copied, 2)
	began := time.Now()
	var down, firstUp, lastDown atomic.Int64
	var downCount, firstByte, lastByte *atomic.Int64
	cp := func(dst net.Conn, src io.Reader, down bool) {
		n, err := io.Copy(dst, src)
		if err == nil {
			if tc, ok := dst.(interface{ CloseWrite() error }); ok {
				err = tc.CloseWrite()
			}
		}
		done <- copied{down, n, err, time.Since(began)}
	}
	var stalled atomic.Bool
	var downAtStall atomic.Int64
	stop := make(chan struct{})
	var watcher sync.WaitGroup
	var firstReady chan struct{}
	if w != nil && w.after > 0 && w.onStall != nil {
		downCount, firstByte, lastByte = &down, &firstUp, &lastDown
		firstReady = make(chan struct{})
		watcher.Go(func() {
			timer := time.NewTimer(w.after)
			defer timer.Stop()
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			fu := firstUp.Load()
			if fu == 0 && down.Load() > 0 {
				select {
				case <-stop:
					return
				case <-firstReady:
					fu = firstUp.Load()
				}
			}
			if fu != 0 {
				if lastDown.Load() >= fu {
					return
				}
				if remaining := time.Until(time.Unix(0, fu).Add(w.after)); remaining > 0 {
					timer.Reset(remaining)
					select {
					case <-stop:
						return
					case <-timer.C:
					}
				}
				if lastDown.Load() >= fu {
					return
				}
			} else if down.Load() > 0 {
				return
			}
			select {
			case <-stop:
				return
			default:
			}
			downAtStall.Store(down.Load())
			stalled.Store(true)
			w.onStall()
		})
	}
	var coreUp, coreDown *atomic.Int64
	if traffic := trafficFor(b); traffic != nil {
		coreUp, coreDown = &traffic.up, &traffic.down
	}
	go cp(a, countedReader{r: b, n: downCount, last: lastByte, also: coreDown}, true)
	go cp(b, countedReader{r: a, first: firstByte, firstReady: firstReady, also: coreUp}, false)
	first := <-done
	close(stop)
	if first.err != nil {
		_ = a.Close()
		_ = b.Close()
	}
	second := <-done
	watcher.Wait()
	r := relayResult{remoteFirst: first.down, elapsed: first.elapsed}
	for _, c := range []copied{first, second} {
		if c.down {
			r.down, r.downErr = c.n, c.err
		} else {
			r.up = c.n
		}
	}
	r.stalled = stalled.Load()
	r.recovered = r.stalled && r.down > downAtStall.Load()
	return r
}

func (p *Proxy) observeRelay(ctx context.Context, host, port, path string, r relayResult) {
	if r.stalled && !r.recovered {
		return
	}
	var op *net.OpError
	remoteError := r.downErr == nil || (errors.As(r.downErr, &op) && op.Op == "read")
	early := r.remoteFirst && remoteError && r.up > 32 && r.down == 0 && r.elapsed < 2*time.Second
	if r.down == 0 && !early {
		return
	}
	if !early {
		p.mu.Lock()
		s := p.historyLocked(host, port).score(path)
		s.earlyFailures = 0
		s.coolUntil = time.Time{}
		if s.kind == KindBlackhole {
			s.kind = KindNone
		}
		p.mu.Unlock()
		return
	}
	p.earlyFailure(ctx, host, port, path, false)
}

func (p *Proxy) observeStall(ctx context.Context, host, port, path string) {
	if ctx.Err() != nil {
		return
	}
	p.mu.Lock()
	m := p.historyLocked(host, port)
	m.cuts++
	m.stalled, m.edge = m.edge, ""
	p.mu.Unlock()
	p.earlyFailure(ctx, host, port, path, true)
}

func (p *Proxy) earlyFailure(ctx context.Context, host, port, path string, stall bool) {
	p.mu.Lock()
	m := p.historyLocked(host, port)
	s := m.score(path)
	s.earlyFailures++
	s.fails++
	s.kind = KindBlackhole
	if s.earlyFailures >= 2 {
		s.coolUntil = time.Now().Add(30 * time.Second)
		if m.winner == path {
			m.winner = ""
		}
	}
	for _, u := range p.ups {
		if u.Name == path {
			u.fails++
			p.noteFailureLocked(m, u, host, KindBlackhole)
			break
		}
	}
	p.mu.Unlock()
	msg := "Early upstream close without response data; route score updated."
	if stall {
		msg = "No response data after the TLS handshake; route score updated."
	}
	p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: path, EarlyClose: true, Stall: stall,
		Failure: KindBlackhole.String(), Err: msg})
}
