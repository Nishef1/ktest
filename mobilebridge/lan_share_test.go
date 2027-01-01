package mobilebridge

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func sharedAddress(t *testing.T, change func(*coresettings.Settings)) string {
	t.Helper()
	out := listenWith(t, true, func(s *coresettings.Settings) { s.LAN = true; change(s) })
	_, port, err := net.SplitHostPort(out.lan)
	if err != nil {
		t.Fatalf("%+v", out)
	}
	return net.JoinHostPort("127.0.0.1", port)
}

func through(t *testing.T, proxy, target string) (int, string) {
	t.Helper()
	address, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(address), DisableKeepAlives: true}}
	response, err := client.Get(target)
	if err != nil {
		return 0, err.Error()
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

func TestSharedPortSpeaksHTTPAndSOCKS(t *testing.T) {
	address := sharedAddress(t, func(*coresettings.Settings) {})
	if reply := greet(t, address, 0); reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("SOCKS5 greeting: %v", reply)
	}
	if code, body := through(t, "http://"+address, "http://127.0.0.1:1/"); code != http.StatusForbidden {
		t.Fatalf("the phone's own services are reachable over HTTP: %d %s", code, body)
	}
	for path, want := range map[string]string{"/": "sharing", "/proxy.pac": "PROXY " + address} {
		response, err := http.Get("http://" + address + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if !strings.Contains(string(body), want) {
			t.Errorf("%s: %s", path, body)
		}
	}
}

func TestSharedHTTPNeedsThePassword(t *testing.T) {
	address := sharedAddress(t, func(s *coresettings.Settings) { s.LANAuth, s.LANUser, s.LANPassword = true, "me", "secret" })
	for account, want := range map[string]int{"": 407, "me:wrong@": 407, "me:secret@": 403} {
		if code, body := through(t, "http://"+account+address, "http://127.0.0.1:1/"); code != want {
			t.Errorf("%q: %d %s", account, code, body)
		}
	}
}

func TestSharedPortCarriesRealTraffic(t *testing.T) {
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "shared") })}
	go func() { _ = server.Serve(web) }()
	defer server.Close()
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: []smartproxy.Upstream{{Name: "test", Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", web.Addr().String())
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	inner, _ := net.Listen("tcp", "127.0.0.1:0")
	outer, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan struct{}, 2)
	go func() { _ = proxy.Serve(ctx, inner); done <- struct{}{} }()
	go func() {
		_ = serveLAN(ctx, proxy, outer, inner.Addr().String(), smartproxy.ListenerPolicy{LAN: true})
		done <- struct{}{}
	}()
	defer func() { cancel(); <-done; <-done }()
	for _, scheme := range []string{"http://", "socks5://"} {
		if code, body := through(t, scheme+outer.Addr().String(), "http://203.0.113.10/"); code != 200 || body != "shared" {
			t.Errorf("%s: %d %s", scheme, code, body)
		}
	}
}

func TestSharingTurnsOnAndOffWhileConnected(t *testing.T) {
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	core, err := connectionsession.Start(context.Background(), proxy, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer core.Stop()
	proxyMu.Lock()
	previous := activeProxy
	activeProxy = &proxySession{core: core, socks: core.SOCKS}
	proxyMu.Unlock()
	defer func() { proxyMu.Lock(); activeProxy = previous; proxyMu.Unlock() }()

	port := strconv.Itoa(freePort(t))
	address := net.JoinHostPort("127.0.0.1", port)
	if err := ShareConnection(`{"lan":true,"lan_port":` + port + `}`); err != nil {
		t.Fatal(err)
	}
	if reply := greet(t, address, 0); reply[0] != 5 {
		t.Fatalf("SOCKS5 greeting: %v", reply)
	}
	if err := ShareConnection(`{"lan":true,"lan_auth":true,"lan_user":"a","lan_password":"b","lan_port":` + port + `}`); err != nil {
		t.Fatal(err)
	}
	if code, _ := through(t, "http://"+address, "http://example.com/"); code != http.StatusProxyAuthRequired {
		t.Fatalf("the new password is not asked for: %d", code)
	}
	if err := ShareConnection(`{"lan":false}`); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("the port stayed open")
	}
	if core.Err() != nil || core.Proxy == nil {
		t.Fatalf("sharing ended the connection: %v", core.Err())
	}
	select {
	case <-core.Done():
		t.Fatal("sharing ended the connection")
	default:
	}
}
