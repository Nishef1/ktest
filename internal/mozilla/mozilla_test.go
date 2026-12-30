package mozilla

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrowserSignInAndCallbackValidation(t *testing.T) {
	ch, err := NewBrowserSignIn(DefaultEndpoints())
	if err != nil {
		t.Fatalf("NewBrowserSignIn: %v", err)
	}
	if !strings.Contains(ch.URL, "code_challenge_method=S256") || !strings.Contains(ch.URL, BrowserClientID) {
		t.Fatalf("unexpected auth URL: %s", ch.URL)
	}
	okURL := fmt.Sprintf("%s?code=abc123&state=%s", BrowserRedirect, ch.State)
	code, err := ExtractCodeFromCallback(okURL, ch.State)
	if err != nil || code != "abc123" {
		t.Fatalf("ExtractCodeFromCallback = %q, %v", code, err)
	}
	if _, err := ExtractCodeFromCallback(fmt.Sprintf("%s?code=abc123&state=wrong", BrowserRedirect), ch.State); err == nil {
		t.Fatal("expected state mismatch error")
	}
	if code, err := ExtractCodeFromCallback("bare-code-xyz", ch.State); err != nil || code != "bare-code-xyz" {
		t.Fatalf("bare code rejected: %q, %v", code, err)
	}
}

func TestExtractJWTExpiryAndStoreRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0)
	payload, _ := json.Marshal(map[string]int64{"iat": now.Unix(), "exp": now.Unix() + 3600})
	jwt := "hdr." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
	if got := ExtractJWTExpiry(jwt, now); got != now.Unix()+3600 {
		t.Fatalf("ExtractJWTExpiry = %d, want %d", got, now.Unix()+3600)
	}

	s := NewStore(filepath.Join(t.TempDir(), "mozilla.json"))
	want := TokenState{Email: "a@b.test", AccessToken: "at", RefreshToken: "rt", ProxyPass: jwt, ProxyPassExp: now.Unix() + 3600}
	if err := s.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got := s.Load()
	if got.Email != want.Email || got.ProxyPass != want.ProxyPass {
		t.Fatalf("Store mismatch: %+v vs %+v", got, want)
	}
	if !got.ProxyPassFresh(now) {
		t.Fatal("expected fresh ProxyPass")
	}
}

func TestMintProxyPassActivatesOnForbidden(t *testing.T) {
	var activated atomic.Bool
	var tokenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if tokenCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("X-Quota-Limit", "5368709120")
			w.Header().Set("X-Quota-Remaining", "4000000000")
			_, _ = w.Write([]byte(`{"token":"aaa.bbb.ccc","expires_at":1800000000}`))
		case "/activate":
			activated.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	ep := Endpoints{GuardianToken: srv.URL + "/token", GuardianAct: srv.URL + "/activate"}
	pass, err := MintProxyPass(context.Background(), srv.Client(), ep, "oauth-tok")
	if err != nil {
		t.Fatalf("MintProxyPass: %v", err)
	}
	if !activated.Load() {
		t.Fatal("expected Guardian activate to be called after 403")
	}
	if pass.Token != "aaa.bbb.ccc" || pass.QuotaLimit != 5368709120 || pass.QuotaRemaining != 4000000000 {
		t.Fatalf("unexpected pass: %+v", pass)
	}
}

func TestParseServerListFiltersQuarantined(t *testing.T) {
	raw := []byte(`{"data":[{"countries":[{
		"code":"NL","name":"Netherlands",
		"cities":[{"code":"ams","name":"Amsterdam","servers":[
			{"hostname":"bad.moz","ipv4_addr_in":"1.1.1.1","quarantined":true,"protocols":["connect"]},
			{"hostname":"good.moz","ipv4_addr_in":"2.2.2.2","weight":200,"protocols":[{"name":"connect","port":2499}]}
		]}]
	}]}]}`)
	countries, err := ParseServerList(raw)
	if err != nil {
		t.Fatalf("ParseServerList: %v", err)
	}
	if len(countries) != 1 || len(countries[0].Cities) != 1 || len(countries[0].Cities[0].Hosts) != 1 {
		t.Fatalf("unexpected parsed list: %+v", countries)
	}
	h := countries[0].Cities[0].Hosts[0]
	if h.Host != "2.2.2.2" || h.Hostname != "good.moz" || h.Port != 2499 {
		t.Fatalf("unexpected host: %+v", h)
	}
}

func selfSignedTLS(t *testing.T) tls.Certificate {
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

func TestRelaySOCKS5ConnectAndRefreshOn407(t *testing.T) {
	// Target TCP echo server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock Mozilla TLS HTTP CONNECT proxy requiring Bearer "fresh-jwt".
	cert := selfSignedTLS(t)
	proxyLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Header.Get("Proxy-Authorization") != "Bearer fresh-jwt" {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				dst, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer dst.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(dst, br) }()
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxyLn.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	var refreshed atomic.Bool
	relay, err := StartRelay(context.Background(), RelayOptions{
		Candidate: Candidate{Host: host, Hostname: "127.0.0.1", Port: port},
		ProxyPass: "stale-jwt",
		TLSConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
		OnAuthRefresh: func(_ context.Context) (string, error) {
			refreshed.Store(true)
			return "fresh-jwt", nil
		},
	})
	if err != nil {
		t.Fatalf("StartRelay: %v", err)
	}
	defer func() {
		relay.Cancel()
		<-relay.Done()
	}()

	// Connect through local SOCKS5 to echoLn.
	sconn, err := net.DialTimeout("tcp", relay.Addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sconn.Close()
	_, _ = sconn.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(sconn, greet[:]); err != nil || greet[1] != 0x00 {
		t.Fatalf("SOCKS greeting failed: %v %v", greet, err)
	}
	_, ePortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var ePort uint16
	_, _ = fmt.Sscanf(ePortStr, "%d", &ePort)
	_, _ = sconn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(ePort >> 8), byte(ePort)})
	var reply [10]byte
	if _, err := io.ReadFull(sconn, reply[:]); err != nil || reply[1] != 0x00 {
		t.Fatalf("SOCKS connect failed: %v %v", reply, err)
	}
	if _, err := sconn.Write([]byte("ping-mozilla")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("ping-mozilla"))
	if _, err := io.ReadFull(sconn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping-mozilla" {
		t.Fatalf("echo mismatch: %q", string(buf))
	}
	if !refreshed.Load() {
		t.Fatal("expected 407 to trigger JWT hot-refresh")
	}
}
