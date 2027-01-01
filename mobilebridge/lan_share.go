package mobilebridge

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/httpproxy"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

const lanWaiting = 128

type sharedConn struct {
	net.Conn
	first []byte
}

func (c *sharedConn) Read(p []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *sharedConn) CloseWrite() error {
	if half, ok := c.Conn.(*net.TCPConn); ok {
		return half.CloseWrite()
	}
	return c.Conn.Close()
}

type handedListener struct {
	address net.Addr
	conns   chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func newHandedListener(address net.Addr) *handedListener {
	return &handedListener{address: address, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *handedListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *handedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *handedListener) Addr() net.Addr { return l.address }

func (l *handedListener) hand(conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-l.done:
		_ = conn.Close()
	}
}

func lanHome(w http.ResponseWriter, r *http.Request) {
	if r.URL != nil && r.URL.Path == "/proxy.pac" {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		_, _ = io.WriteString(w, `function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || shExpMatch(host, "*.local") || shExpMatch(host, "127.*") || shExpMatch(host, "10.*") || shExpMatch(host, "192.168.*")) return "DIRECT";
  return "PROXY `+safeHost(r.Host)+`";
}
`)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "KTest is sharing its connection here.\nSet this address and port as the HTTP or SOCKS5 proxy on your device.\n")
}

func safeHost(host string) string {
	name, port, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(name) == nil {
		return "0.0.0.0:1"
	}
	return net.JoinHostPort(name, port)
}

func serveLAN(ctx context.Context, proxy *smartproxy.Proxy, listener net.Listener, upstream string, policy smartproxy.ListenerPolicy) error {
	ctx, cancel := context.WithCancel(ctx)
	socks, web := newHandedListener(listener.Addr()), newHandedListener(listener.Addr())
	bridge := &httpproxy.Server{Upstream: upstream, Home: http.HandlerFunc(lanHome)}
	if policy.User != "" || policy.Password != "" {
		bridge.Allow = func(user, password string) bool {
			return subtle.ConstantTimeCompare([]byte(user), []byte(policy.User))&subtle.ConstantTimeCompare([]byte(password), []byte(policy.Password)) == 1
		}
	}
	var running sync.WaitGroup
	running.Go(func() { _ = proxy.ServeWith(ctx, socks, policy) })
	running.Go(func() { _ = bridge.ServeShared(ctx, web) })
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer func() {
		cancel()
		stop()
		_ = socks.Close()
		_ = web.Close()
		running.Wait()
	}()
	waiting := make(chan struct{}, lanWaiting)
	for {
		conn, err := listener.Accept()
		if err != nil {
			var temporary net.Error
			if ctx.Err() == nil && errors.As(err, &temporary) && temporary.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !policy.Admits(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		select {
		case waiting <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		running.Go(func() {
			defer func() { <-waiting }()
			release := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer release()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			first := make([]byte, 1)
			if _, err := io.ReadFull(conn, first); err != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			shared := &sharedConn{Conn: conn, first: first}
			if first[0] == 5 {
				socks.hand(shared)
			} else {
				web.hand(shared)
			}
		})
	}
}
