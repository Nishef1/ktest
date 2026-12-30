package mobilebridge

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startMockSOCKS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				m := make([]byte, hdr[1])
				_, _ = io.ReadFull(conn, m)
				_, _ = conn.Write([]byte{5, 0})
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 1:
					var b [4]byte
					_, _ = io.ReadFull(conn, b[:])
					host = net.IP(b[:]).String()
				case 3:
					var n [1]byte
					_, _ = io.ReadFull(conn, n[:])
					b := make([]byte, n[0])
					_, _ = io.ReadFull(conn, b)
					host = string(b)
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				port := int(binary.BigEndian.Uint16(pb[:]))
				dst, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(dst, conn) }()
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProbeHTTPSThroughSOCKSAccepts204AndRejects403(t *testing.T) {
	socksAddr := startMockSOCKS(t)
	cert := testCert(t)
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if req.URL.Path == "/ok" {
					_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				} else {
					_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				}
			}(c)
		}
	}()

	cfg := &tls.Config{InsecureSkipVerify: true}
	rtt, code, err := probeHTTPSThroughSOCKS(context.Background(), socksAddr, "https://"+tlsLn.Addr().String()+"/ok", cfg)
	if err != nil || code != 204 || rtt < 0 {
		t.Fatalf("expected 204 OK, got rtt=%v code=%d err=%v", rtt, code, err)
	}
	if _, _, err := probeHTTPSThroughSOCKS(context.Background(), socksAddr, "https://"+tlsLn.Addr().String()+"/blocked", cfg); err == nil {
		t.Fatal("expected HTTP 403 to fail real verification")
	}
}

func TestUpdateProtoPingResultPromotesVerified(t *testing.T) {
	protoPingMu.Lock()
	prev := protoPingResults
	protoPingResults = []ProtocolPingResult{
		{ID: "a", Label: "A", Status: "reachable", RTTMS: 120},
		{ID: "b", Label: "B", Status: "reachable", RTTMS: 300},
	}
	protoPingMu.Unlock()
	defer func() {
		protoPingMu.Lock()
		protoPingResults = prev
		protoPingMu.Unlock()
	}()

	updateProtoPingResult(ProtocolPingResult{ID: "b", Label: "B", Status: "verified", RTTMS: 240, Verified: true, Detail: "Real HTTPS 204"})
	protoPingMu.Lock()
	first := protoPingResults[0]
	protoPingMu.Unlock()
	if first.ID != "b" || !first.Verified || first.Status != "verified" {
		t.Fatalf("expected verified b first, got %+v", first)
	}
}

func TestVerifyRunsTheVariantItsRowNames(t *testing.T) {
	want := map[string]func(aether.Profile) bool{
		"masque-h3-stun":    func(p aether.Profile) bool { return p.ExitNode() == "udp-stun" },
		"masque-h3-direct":  func(p aether.Profile) bool { return p.ExitNode() == "" && !p.Has("-6") },
		"masque-h2-chess":   func(p aether.Profile) bool { return p.Value("--masque-sni") == "www.chess.com" },
		"masque-h2-chatgpt": func(p aether.Profile) bool { return p.Value("--masque-sni") == "chatgpt.com" },
	}
	for id, ok := range want {
		entry, found := findProtocolEntry(id)
		if !found {
			t.Fatalf("missing entry %s", id)
		}
		p, err := verifyAetherProfile(entry, "")
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if p.Method() != entry.Method || !ok(p) {
			t.Errorf("%s picked %q %v", id, p.Label, p.Args)
		}
	}
	// Every Aether row must resolve to a profile on an IPv4 network.
	for _, entry := range allProtocolEntries() {
		if entry.Mode != "aether" || entry.IPVersion == "v6" {
			continue
		}
		if _, err := verifyAetherProfile(entry, ""); err != nil {
			t.Errorf("%s: %v", entry.ID, err)
		}
	}
}

func TestProbeUntilReadyRetriesAndStopsWhenCoreExits(t *testing.T) {
	attempts := 0
	_, code, err := probeUntilReady(context.Background(), nil, func(context.Context) (time.Duration, int, error) {
		attempts++
		if attempts < 2 {
			return 0, 0, errors.New("connection refused")
		}
		return time.Millisecond, 204, nil
	})
	if err != nil || code != 204 || attempts != 2 {
		t.Fatalf("code=%d attempts=%d err=%v", code, attempts, err)
	}
	exited := make(chan struct{})
	close(exited)
	if _, _, err := probeUntilReady(context.Background(), exited, func(context.Context) (time.Duration, int, error) {
		return 0, 0, errors.New("connection refused")
	}); err == nil {
		t.Fatal("expected an error once the core has exited")
	}
}
