package smartproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/packetdesync"
)

func capturedClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	buf := make([]byte, 16*1024)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	return buf[:n]
}

func TestSNIRangeFindsTheHostName(t *testing.T) {
	f := capturedClientHello(t, "www.youtube.com")
	start, end, ok := sniRange(f)
	if !ok || string(f[start:end]) != "www.youtube.com" {
		t.Fatalf("range %d-%d ok=%v", start, end, ok)
	}
	if _, _, ok := sniRange([]byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Fatal("non-TLS data parsed")
	}
}

func TestSplitRecordsPreserveThePayload(t *testing.T) {
	f := capturedClientHello(t, "www.youtube.com")
	cuts := cutsInSNI(f, 2)
	start, end, _ := sniRange(f)
	if len(cuts) != 2 || cuts[0] <= start || cuts[1] >= end || cuts[0] >= cuts[1] {
		t.Fatalf("cuts %v not strictly inside SNI %d-%d", cuts, start, end)
	}
	recs, err := splitRecords(f, cuts)
	if err != nil || len(recs) != 3 {
		t.Fatalf("recs=%d err=%v", len(recs), err)
	}
	var payload []byte
	for _, r := range recs {
		if r[0] != 0x16 || int(r[3])<<8|int(r[4]) != len(r)-5 {
			t.Fatalf("bad record header % x", r[:5])
		}
		payload = append(payload, r[5:]...)
	}
	if !bytes.Equal(payload, f[5:]) {
		t.Fatal("payload changed by splitting")
	}
}

func TestEveryDesyncFamilyCompletesARealHandshake(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.EnableHTTP2 = false
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	for _, u := range DesyncUpstreams() {
		u := u
		if strings.Contains(u.Name, "zerocopy") || strings.Contains(u.Name, "oob.0") {
			// Packet families are designed so the decoy/urgent byte never
			// reaches the server (short TTL / OOB); on loopback it would,
			// so they are covered by the fallback tests below instead.
			continue
		}
		t.Run(u.Name, func(t *testing.T) {
			raw, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			c := tls.Client(&firstWriteConn{Conn: raw, send: u.Send}, &tls.Config{ServerName: "example.com", RootCAs: pool})
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			if err := c.Handshake(); err != nil {
				t.Fatalf("handshake failed: %v", err)
			}
		})
	}
}

type firstWriteConn struct {
	net.Conn
	send func(net.Conn, []byte) error
	done bool
}

func (c *firstWriteConn) Write(p []byte) (int, error) {
	if !c.done {
		c.done = true
		if err := c.send(c.Conn, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestPacketDesyncFamiliesMatchPlatformSupport(t *testing.T) {
	names := map[string]bool{}
	for _, u := range DesyncUpstreams() {
		names[u.Name] = true
		if u.Send == nil {
			t.Errorf("upstream %q has no Send", u.Name)
		}
	}
	hasZeroCopy, hasOOB := false, false
	for name := range names {
		hasZeroCopy = hasZeroCopy || strings.Contains(name, "zerocopy")
		hasOOB = hasOOB || strings.Contains(name, "oob.0")
	}
	if hasZeroCopy != packetdesync.ZeroCopySupported() {
		t.Fatalf("zerocopy family present=%v, supported=%v", hasZeroCopy, packetdesync.ZeroCopySupported())
	}
	if hasOOB != packetdesync.OOBSupported() {
		t.Fatalf("oob.0 family present=%v, supported=%v", hasOOB, packetdesync.OOBSupported())
	}
}

func TestSendPacketDesyncFallsBackBeforeAnyByteSent(t *testing.T) {
	flight := capturedClientHello(t, "example.com")
	// Non-TCP conn: plain fallback writes the flight untouched.
	a, b := net.Pipe()
	go func() {
		_ = sendPacketDesync(a, flight, func(*net.TCPConn) error {
			return errors.New("must not be called for non-TCP")
		})
	}()
	got := make([]byte, len(flight))
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(b, got); err != nil || !bytes.Equal(got, flight) {
		t.Fatalf("fallback flight mismatch err=%v", err)
	}
	a.Close()
	b.Close()

	// TCP conn where the strategy fails before sending: plain fallback.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback TCP unavailable: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, len(flight))
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write(buf)
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := sendPacketDesync(raw, flight, func(*net.TCPConn) error {
		return packetdesync.ErrZeroCopyUnsupported
	}); err != nil {
		t.Fatalf("fallback send: %v", err)
	}
	echo := make([]byte, len(flight))
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(raw, echo); err != nil || !bytes.Equal(echo, flight) {
		t.Fatalf("echo mismatch err=%v", err)
	}
}

func TestSendPacketDesyncNeverRewritesPartialFlight(t *testing.T) {
	flight := capturedClientHello(t, "example.com")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback TCP unavailable: %v", err)
	}
	defer ln.Close()
	received := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf, _ := io.ReadAll(c)
		received <- buf
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tcpConn, ok := raw.(*net.TCPConn)
	if !ok {
		t.Fatal("loopback dial did not return TCPConn")
	}
	err = packetDesyncSend(raw, tcpConn, flight, func(*net.TCPConn) error {
		return fmt.Errorf("%w: simulated", packetdesync.ErrHelloPartiallySent)
	})
	if !errors.Is(err, packetdesync.ErrHelloPartiallySent) {
		t.Fatalf("expected partial-send error, got %v", err)
	}
	raw.Close()
	if buf := <-received; len(buf) != 0 {
		t.Fatalf("partial flight was rewritten: %d bytes received", len(buf))
	}
}

func TestSendPacketDesyncSkipsLoopbackDestinations(t *testing.T) {
	flight := capturedClientHello(t, "example.com")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback TCP unavailable: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, len(flight))
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write(buf)
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	called := false
	if err := sendPacketDesync(raw, flight, func(*net.TCPConn) error {
		called = true
		return errors.New("packet strategy must not engage on loopback")
	}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("packet strategy engaged for loopback destination")
	}
	echo := make([]byte, len(flight))
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(raw, echo); err != nil || !bytes.Equal(echo, flight) {
		t.Fatalf("plain flight not delivered err=%v", err)
	}
}

func TestSiblingAddressMethodsDialTheNamedEdgeOnlyForTheirSites(t *testing.T) {
	var asked, resolved atomic.Value
	good := serve(t, func(c net.Conn) { _, _ = c.Write(serverHello); time.Sleep(200 * time.Millisecond) })
	var sibling Upstream
	for _, u := range DesyncUpstreams() {
		if u.Via == "www.instagram.com" {
			sibling = u
		}
	}
	if sibling.Via == "" || sibling.Match("example.com") || !sibling.Match("scontent.cdninstagram.com") {
		t.Fatalf("instagram edge method is wrong: %+v", sibling.Name)
	}
	sibling.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		asked.Store(address)
		return dialTo(good, nil)(ctx, network, address)
	}
	p, addr := startProxy(t, []Upstream{sibling})
	p.cfg.Resolve = func(_ context.Context, host string) ([]string, error) {
		resolved.Store(host)
		return []string{"192.0.2.7"}, nil
	}
	if got := viaProxy(t, addr, "scontent.cdninstagram.com", "443", clientHello()); !bytes.Equal(got, serverHello) {
		t.Fatalf("got %x", got)
	}
	if got, _ := asked.Load().(string); got != net.JoinHostPort("192.0.2.7", "443") {
		t.Fatalf("dialled %q, want the resolved edge", got)
	}
	if got, _ := resolved.Load().(string); got != "www.instagram.com" {
		t.Fatalf("resolved %q, want the sibling edge", got)
	}
}
