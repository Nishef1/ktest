package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

const (
	stallSilence  = 6 * time.Second
	stallWindow   = 90 * time.Second
	stallReceived = 64 << 10
	cutLifetime   = 12 * time.Hour
	rescueWait    = 25 * time.Second
)

type cutMemory struct {
	mu      sync.Mutex
	path    string
	network string
	until   map[string]time.Time
}

func loadCutMemory(path, network string) *cutMemory {
	c := &cutMemory{path: path, network: network, until: map[string]time.Time{}}
	if data, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(data, &c.until) != nil || c.until == nil {
			c.until = map[string]time.Time{}
		}
	}
	return c
}

func (c *cutMemory) active() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Before(c.until[c.network])
}

func (c *cutMemory) mark() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for network, until := range c.until {
		if now.After(until) {
			delete(c.until, network)
		}
	}
	c.until[c.network] = now.Add(cutLifetime)
	if c.path == "" || c.network == "" {
		return
	}
	if data, err := json.Marshal(c.until); err == nil && os.MkdirAll(filepath.Dir(c.path), 0o700) == nil {
		_ = os.WriteFile(c.path, data, 0o600)
	}
}

type stallConn struct {
	net.Conn
	received atomic.Int64
	last     atomic.Int64
}

func (s *stallConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		s.received.Add(int64(n))
		s.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func stalled(began, sent, received, now time.Time, bytes int64) bool {
	return now.Sub(began) < stallWindow && bytes < stallReceived && sent.After(received) && now.Sub(received) >= stallSilence
}

func (b *wsBridge) watchStall(ctx context.Context, conn net.Conn, sent func() time.Time) net.Conn {
	if b.rescue == nil {
		return conn
	}
	s := &stallConn{Conn: conn}
	began := time.Now()
	s.last.Store(began.UnixNano())
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if now.Sub(began) >= stallWindow || s.received.Load() >= stallReceived {
					return
				}
				if stalled(began, sent(), time.Unix(0, s.last.Load()), now, s.received.Load()) {
					b.cut.mark()
					if b.note != nil {
						b.note("This line cuts Windscribe after the first packets; the next attempt goes through WARP")
					}
					_ = conn.Close()
					return
				}
			}
		}
	}()
	return s
}

func (b *wsBridge) throughRescue(ctx context.Context, host, port string, first []byte, input io.Reader) (net.Conn, error) {
	wait, cancel := context.WithTimeout(ctx, rescueWait)
	defer cancel()
	c, err := b.rescue(wait, host, port)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(first); err != nil {
		_ = c.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	go func() {
		defer stop()
		_, _ = io.Copy(c, input)
		_ = c.Close()
	}()
	if b.report != nil {
		b.report(smartproxy.Event{Host: host, Site: host, Path: "WARP", TCPOnly: true})
	}
	return c, nil
}

func dialWhenExitWorks(p *smartproxy.Proxy, demand func()) proxyDial {
	return func(ctx context.Context, host, port string) (net.Conn, error) {
		demand()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for !p.HasWorkingExit() {
			select {
			case <-ctx.Done():
				return nil, errors.New("no WARP address answered yet")
			case <-ticker.C:
			}
		}
		return p.DialExitCarrier(ctx, host, port)
	}
}

func startWindscribeRescue(ctx context.Context, o connectOptions, routes []smartproxy.Upstream, verify smartproxy.Config, t *term) (proxyDial, func(), error) {
	o.mode, o.noWarp = ModeWindscribeAether, false
	settings := smartproxy.Config{Upstreams: append([]smartproxy.Upstream(nil), routes...), Stagger: o.stagger, FirstByteTimeout: o.firstByte,
		VerifyAddress: verify.VerifyAddress, VerifyExit: verify.VerifyExit, VerifyCarrier: verify.VerifyCarrier}
	o.mode.configure(&settings)
	proxy, err := smartproxy.New(settings)
	if err != nil {
		return nil, nil, err
	}
	unpin := keepWARPDirect(&o, t)
	_, stop := startWarp(ctx, o, proxy, newTerm(io.Discard))
	watch, cancel := context.WithCancel(ctx)
	go func() {
		if waitForExit(watch, proxy.HasWorkingExit) {
			t.Line(toneOK, "WARP carrier ready for Windscribe")
		}
	}()
	return dialWhenExitWorks(proxy, func() {}), func() { cancel(); stop(); unpin() }, nil
}
