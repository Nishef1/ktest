package mozilla

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// RelayOptions configures the local SOCKS5 -> TLS CONNECT Mozilla relay.
type RelayOptions struct {
	Candidate     Candidate
	ProxyPass     string
	ListenAddr    string // defaults to "127.0.0.1:0"
	TLSConfig     *tls.Config
	UseUTLS       bool // defaults to true when TLSConfig is nil
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	OnAuthRefresh func(ctx context.Context) (string, error)
}

// Relay accepts local SOCKS5 TCP connections and forwards each stream through
// a Mozilla HTTPS CONNECT proxy edge using a Bearer ProxyPass JWT.
type Relay struct {
	Addr string

	candidate   Candidate
	tlsCfg      *tls.Config
	useUTLS     bool
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	onRefresh   func(context.Context) (string, error)
	jwt         atomic.Value

	ln      net.Listener
	cancel  context.CancelFunc
	done    chan struct{}
	refresh sync.Mutex

	warmMu  sync.Mutex
	warm    []warmEdge
	lastUse time.Time
	filling bool
	closed  bool

	splitting atomic.Bool
}

// StartRelay launches the local loopback SOCKS5 relay.
func StartRelay(parent context.Context, opts RelayOptions) (*Relay, error) {
	if strings.TrimSpace(opts.Candidate.Host) == "" || opts.Candidate.Port <= 0 {
		return nil, errors.New("mozilla relay requires a valid proxy candidate")
	}
	if strings.TrimSpace(opts.ProxyPass) == "" {
		return nil, errors.New("mozilla relay requires a ProxyPass JWT")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	useUTLS := opts.TLSConfig == nil && opts.UseUTLS
	r := &Relay{
		Addr:        ln.Addr().String(),
		candidate:   opts.Candidate,
		tlsCfg:      opts.TLSConfig,
		useUTLS:     useUTLS,
		dialContext: opts.DialContext,
		onRefresh:   opts.OnAuthRefresh,
		ln:          ln,
		cancel:      cancel,
		done:        make(chan struct{}),
	}
	r.jwt.Store(strings.TrimSpace(opts.ProxyPass))

	go r.serve(ctx)
	return r, nil
}

// UpdateJWT hot-swaps the ProxyPass JWT for subsequent CONNECT streams.
func (r *Relay) UpdateJWT(token string) {
	if trimmed := strings.TrimSpace(token); trimmed != "" {
		r.jwt.Store(trimmed)
	}
}

// CurrentJWT returns the active ProxyPass JWT.
func (r *Relay) CurrentJWT() string {
	v, _ := r.jwt.Load().(string)
	return v
}

// Cancel stops accepting new connections asynchronously.
func (r *Relay) Cancel() {
	r.cancel()
	_ = r.ln.Close()
	r.closeWarm()
}

// Done is closed when the relay listener has exited.
func (r *Relay) Done() <-chan struct{} {
	return r.done
}

func (r *Relay) serve(ctx context.Context) {
	defer close(r.done)
	defer r.ln.Close()
	go func() {
		<-ctx.Done()
		_ = r.ln.Close()
	}()
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handleSOCKS5(ctx, conn)
	}
}

func (r *Relay) handleSOCKS5(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	targetHost, err := readSOCKSAddr(client, req[3])
	if err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	targetPort := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))

	upstream, br, err := r.openConnectWithRetry(ctx, target)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		if br != nil && br.Buffered() > 0 {
			_, _ = io.CopyN(client, br, int64(br.Buffered()))
		}
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (r *Relay) openConnectWithRetry(ctx context.Context, target string) (net.Conn, *bufio.Reader, error) {
	used := r.CurrentJWT()
	conn, br, code, err := r.openConnect(ctx, target, used)
	if err == nil {
		return conn, br, nil
	}
	if (code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusProxyAuthRequired) && r.onRefresh != nil {
		fresh, rerr := r.refreshJWT(ctx, used)
		if rerr == nil {
			conn, br, _, err = r.openConnect(ctx, target, fresh)
			return conn, br, err
		}
	}
	return nil, nil, err
}

func (r *Relay) refreshJWT(ctx context.Context, rejected string) (string, error) {
	r.refresh.Lock()
	defer r.refresh.Unlock()
	if current := r.CurrentJWT(); current != rejected {
		return current, nil
	}
	fresh, err := r.onRefresh(ctx)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(fresh) == "" {
		return "", errors.New("mozilla: refresh returned no ProxyPass")
	}
	r.UpdateJWT(fresh)
	return r.CurrentJWT(), nil
}

func (r *Relay) openConnect(ctx context.Context, target, jwt string) (net.Conn, *bufio.Reader, int, error) {
	if conn := r.takeWarm(); conn != nil {
		r.refill(ctx)
		tunnel, br, code, err := r.requestConnect(conn, target, jwt)
		if err == nil || code != 0 {
			return tunnel, br, code, err
		}
	} else {
		r.refill(ctx)
	}
	conn, err := r.dialEdge(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	return r.requestConnect(conn, target, jwt)
}

func (r *Relay) dialEdge(ctx context.Context) (net.Conn, error) {
	split := r.splitting.Load()
	conn, reached, err := r.handshakeEdge(ctx, split)
	if err == nil || split || !reached || ctx.Err() != nil {
		return conn, err
	}
	if conn, _, again := r.handshakeEdge(ctx, true); again == nil {
		r.splitting.Store(true)
		return conn, nil
	}
	return nil, err
}

func (r *Relay) handshakeEdge(ctx context.Context, split bool) (net.Conn, bool, error) {
	edgeAddr := net.JoinHostPort(r.candidate.Host, strconv.Itoa(r.candidate.Port))
	var raw net.Conn
	var err error
	if r.dialContext != nil {
		raw, err = r.dialContext(ctx, "tcp", edgeAddr)
	} else {
		d := net.Dialer{Timeout: 8 * time.Second}
		raw, err = d.DialContext(ctx, "tcp", edgeAddr)
	}
	if err != nil {
		return nil, false, err
	}
	_ = raw.SetDeadline(time.Now().Add(edgeDeadline))
	plain := raw
	if split {
		raw = &splitHello{Conn: raw, name: []byte(r.candidate.Hostname)}
	}

	var tconn interface {
		net.Conn
		HandshakeContext(context.Context) error
	}
	switch {
	case r.tlsCfg != nil:
		cfg := r.tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = r.candidate.Hostname
		}
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"http/1.1"}
		}
		tconn = tls.Client(raw, cfg)
	case r.useUTLS:
		uc, err := firefoxClient(raw, r.candidate.Hostname)
		if err != nil {
			_ = plain.Close()
			return nil, false, err
		}
		tconn = uc
	default:
		tconn = tls.Client(raw, &tls.Config{
			ServerName: r.candidate.Hostname,
			NextProtos: []string{"http/1.1"},
		})
	}
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = plain.Close()
		return nil, true, err
	}
	return tconn, true, nil
}

func (r *Relay) requestConnect(tconn net.Conn, target, jwt string) (net.Conn, *bufio.Reader, int, error) {
	_ = tconn.SetDeadline(time.Now().Add(edgeDeadline))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nUser-Agent: %s\r\nProxy-Connection: keep-alive\r\n\r\n",
		target, target, jwt, DefaultUserAgent)
	if _, err := io.WriteString(tconn, req); err != nil {
		_ = tconn.Close()
		return nil, nil, 0, err
	}
	br := bufio.NewReader(tconn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = tconn.Close()
		return nil, nil, 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = tconn.Close()
		return nil, nil, resp.StatusCode, fmt.Errorf("mozilla proxy CONNECT HTTP %d", resp.StatusCode)
	}
	return tconn, br, resp.StatusCode, nil
}

func firefoxClient(raw net.Conn, serverName string) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_Auto)
	if err != nil {
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uc := utls.UClient(raw, &utls.Config{ServerName: serverName}, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uc, nil
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	default:
		return "", errors.New("unsupported SOCKS address type")
	}
}
