// Package httpproxy exposes a loopback-only HTTP proxy for software (such as
// Windscribe) that supports an upstream HTTP proxy but not a SOCKS5 proxy.
// TLS remains end-to-end between the application and its destination.
package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/sockswire"
)

// Server bridges HTTP CONNECT or absolute-form HTTP requests into a local
// SOCKS5 CONNECT server. It does not change system DNS, routes or certificates.
// Dial, when supplied, replaces the generic SOCKS5 bridge. Windscribe uses it
// to restrict HTTP CONNECT to local anti-DPI paths. HTTP 200 only confirms TCP.
type Server struct {
	Upstream string
	Dial     func(context.Context, string, string) (net.Conn, error)
}

func isLoopback(addr net.Addr) bool {
	t, ok := addr.(*net.TCPAddr)
	return ok && t.IP != nil && t.IP.IsLoopback()
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if !isLoopback(listener.Addr()) {
		return errors.New("refusing non-loopback HTTP proxy listener")
	}
	up, err := net.ResolveTCPAddr("tcp", s.Upstream)
	if err != nil || up.IP == nil || !up.IP.IsLoopback() || up.Port == 0 {
		return errors.New("SOCKS5 upstream must be a loopback address")
	}
	if listener.Addr().String() == up.String() {
		return errors.New("HTTP bridge cannot proxy through itself")
	}
	serveCtx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var handlers sync.WaitGroup
	closing := false
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if closing {
				mu.Unlock()
				return
			}
			handlers.Add(1)
			mu.Unlock()
			defer handlers.Done()
			s.handle(w, r)
		}),
		ReadHeaderTimeout: 8 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return serveCtx },
	}
	stop := context.AfterFunc(serveCtx, func() { _ = listener.Close() })
	err = server.Serve(listener)
	mu.Lock()
	closing = true
	mu.Unlock()
	cancel()
	stop()
	_ = server.Close()
	handlers.Wait()
	if errors.Is(err, http.ErrServerClosed) || (ctx.Err() != nil && errors.Is(err, net.ErrClosed)) {
		return nil
	}
	return err
}

func validTarget(addr string) (string, int, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "", 0, errors.New("CONNECT requires host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid target port")
	}
	host = strings.TrimSuffix(host, ".")
	if strings.EqualFold(host, "localhost") {
		return "", 0, errors.New("loopback destinations are not permitted")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return "", 0, errors.New("local destinations are not permitted")
		}
	} else if len(host) > 255 || strings.ContainsAny(host, "\x00/\\ \t\r\n@") {
		return "", 0, errors.New("invalid target hostname")
	}
	return host, port, nil
}

func (s *Server) socksDial(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := validTarget(target)
	if err != nil {
		return nil, err
	}
	if s.Dial != nil {
		return s.Dial(ctx, host, strconv.Itoa(port))
	}
	return sockswire.Dial(ctx, s.Upstream, host, strconv.Itoa(port), 8*time.Second)
}

func closeWrite(c net.Conn) {
	if t, ok := c.(interface{ CloseWrite() error }); ok {
		_ = t.CloseWrite()
	}
}

func relay(client net.Conn, buffered *bufio.ReadWriter, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	done := make(chan error, 2)
	go func() { _, err := io.Copy(upstream, buffered); closeWrite(upstream); done <- err }()
	go func() { _, err := io.Copy(client, upstream); closeWrite(client); done <- err }()
	if err := <-done; err != nil {
		_ = client.Close()
		_ = upstream.Close()
	} else {
		// Bound both reads and writes after a half-close. A blocked write
		// would otherwise keep the relay alive beyond the existing grace.
		deadline := time.Now().Add(30 * time.Second)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	<-done
}

func removeHopHeaders(h http.Header) {
	for _, field := range strings.Split(h.Get("Connection"), ",") {
		h.Del(strings.TrimSpace(field))
	}
	for _, field := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(field)
	}
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		upstream, err := s.socksDial(r.Context(), r.Host)
		if err != nil {
			http.Error(w, "upstream connect failed", http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			http.Error(w, "hijack unsupported", 500)
			return
		}
		client, buffered, err := hijacker.Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		// net/http no longer owns hijacked CONNECT sockets. Tie both legs to
		// the serving context so leaving a mode also stops its active tunnels.
		stop := context.AfterFunc(r.Context(), func() { _ = client.Close(); _ = upstream.Close() })
		defer stop()
		if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			err = buffered.Flush()
		}
		if err != nil {
			client.Close()
			upstream.Close()
			return
		}
		relay(client, buffered, upstream)
		return
	}
	// Support absolute-form HTTP requests for clients with non-CONNECT API calls.
	if r.URL == nil || !r.URL.IsAbs() || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "absolute URL or CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	target := r.URL.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		port := "80"
		if r.URL.Scheme == "https" {
			port = "443"
		}
		target = net.JoinHostPort(r.URL.Hostname(), port)
	}
	if _, _, err := validTarget(target); err != nil {
		http.Error(w, "target blocked", http.StatusForbidden)
		return
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 20 * time.Second,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) { return s.socksDial(ctx, address) },
	}
	defer transport.CloseIdleConnections()
	req := r.Clone(r.Context())
	req.RequestURI = ""
	req.Header = r.Header.Clone()
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	removeHopHeaders(req.Header)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	removeHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, v := range values {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// ProxyURL helps integration tests and optional HTTP-aware clients.
func ProxyURL(addr string) (*url.URL, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("HTTP proxy URL must be loopback")
	}
	return &url.URL{Scheme: "http", Host: addr}, nil
}
