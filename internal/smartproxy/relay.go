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
	up, down    int64
	downErr     error
	remoteFirst bool
	elapsed     time.Duration
	// stalled: the stall watch fired (and already scored the route);
	// recovered: response data arrived after all, so it was only slow.
	stalled, recovered bool
}

// stallWatch fires once when a young TLS flow goes dark: nothing arrived
// after the ServerHello, or the client's first flight after it got no answer,
// for after. A healthy server answers both at once (the rest of its handshake
// flight, then a session ticket or the response), so silence there is the
// "handshake allowed, then blackholed" filter, even while the socket is open.
type stallWatch struct {
	after   time.Duration
	onStall func()
}

type countedReader struct {
	r          io.Reader
	n          *atomic.Int64
	first      *atomic.Int64 // UnixNano of the first byte, when tracked
	firstReady chan struct{} // closed once when the first byte is observed
	last       *atomic.Int64 // UnixNano of the latest byte, when tracked
	also       *atomic.Int64 // UnixNano of the latest byte from a loopback core, when tracked
}

func (c countedReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.n.Add(int64(n))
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

// Keep bounded, process-local evidence for loopback cores. The relay holds
// pointers to one entry; evicted entries cannot be recreated by stale writes.
// No ticker, background cleanup or network traffic is needed.
const maxCoreActivityEntries = 512

type coreTraffic struct {
	up, down atomic.Int64
	created  int64
}

var coreTrafficMu sync.Mutex
var coreTrafficByAddr = map[string]*coreTraffic{}

func trafficFor(c net.Conn) *coreTraffic {
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil || !addr.IP.IsLoopback() {
		return nil
	}
	key := addr.AddrPort().String()
	coreTrafficMu.Lock()
	defer coreTrafficMu.Unlock()
	if v := coreTrafficByAddr[key]; v != nil {
		return v
	}
	if len(coreTrafficByAddr) >= maxCoreActivityEntries {
		var oldestKey string
		var oldest int64
		for k, v := range coreTrafficByAddr {
			last := max(v.created, v.up.Load(), v.down.Load())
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

func lastActivity(addr string, upstream bool) time.Time {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		addr = ap.String()
	}
	coreTrafficMu.Lock()
	v := coreTrafficByAddr[addr]
	coreTrafficMu.Unlock()
	if v != nil {
		ns := v.down.Load()
		if upstream {
			ns = v.up.Load()
		}
		if ns != 0 {
			return time.Unix(0, ns)
		}
	}
	return time.Time{}
}

// LastCoreDownstream reports the last relayed byte from a loopback core.
func LastCoreDownstream(addr string) time.Time { return lastActivity(addr, false) }

// LastCoreUpstream reports the last application byte toward a loopback core.
func LastCoreUpstream(addr string) time.Time { return lastActivity(addr, true) }

func pipe(a, b net.Conn) relayResult { return pipeWatch(a, b, nil) }

// pipeWatch relays client a and upstream b until both directions end.
func pipeWatch(a, b net.Conn, w *stallWatch) relayResult {
	type copied struct {
		down    bool
		n       int64
		err     error
		elapsed time.Duration
	}
	done := make(chan copied, 2)
	began := time.Now()
	var up, down, firstUp, lastDown atomic.Int64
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
		firstReady = make(chan struct{})
		watcher.Go(func() {
			// At most two deadlines per young flow. Once the server has
			// spoken, wait for actual client data instead of polling an
			// idle TLS connection indefinitely.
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
				// A server byte racing the deadline is evidence against a stall.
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
	go cp(a, countedReader{r: b, n: &down, last: &lastDown, also: coreActivityFor(b)}, true)
	go cp(b, countedReader{r: a, n: &up, first: &firstUp, firstReady: firstReady, also: coreSentFor(b)}, false)
	first := <-done
	close(stop)
	// A failed copy is not a graceful TCP half-close. Release the opposite
	// direction even when it is blocked in Write, not only in Read.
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
		return // observeStall already scored this connection
	}
	// A client-initiated close or small TLS alert is inconclusive. Only two
	// repeated, prompt upstream closes without response data put a route into
	// a temporary cooldown. Requests already handed to the client are not replayed.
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
			s.kind = KindNone // real data delivery supersedes the earlier silent flow
		}
		p.mu.Unlock()
		return
	}
	p.earlyFailure(ctx, host, port, path, false)
}

// observeStall scores a relayed flow that went silent after the handshake.
// The connection stays open: a slow server can still answer, and nothing is
// replayed after the client has received bytes.
func (p *Proxy) observeStall(ctx context.Context, host, port, path string) {
	if ctx.Err() != nil {
		return
	}
	p.earlyFailure(ctx, host, port, path, true)
}

// earlyFailure records that a route passed the handshake but was then cut or
// blackholed. Two in a row put it into a temporary cooldown.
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
