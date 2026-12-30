package smartproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

func named(t *testing.T, ups []Upstream, name string) Upstream {
	t.Helper()
	at := slices.IndexFunc(ups, func(u Upstream) bool { return u.Name == name })
	if at < 0 {
		t.Fatalf("%q is missing", name)
	}
	return ups[at]
}

func TestAlertFirstIsOfferedForGoogleHostsOnly(t *testing.T) {
	up := named(t, DesyncUpstreams(), "self: warning alert first")
	for _, host := range []string{"www.youtube.com", "i.ytimg.com", "rr1---sn-a.googlevideo.com", "youtubei.googleapis.com"} {
		if !up.Match(host) {
			t.Fatalf("%s is not matched", host)
		}
	}
	for _, host := range []string{"x.com", "discord.com", "notyoutube.com", "youtube.com.example"} {
		if up.Match(host) {
			t.Fatalf("%s is matched", host)
		}
	}
	flight := capturedClientHello(t, "www.youtube.com")
	stream := concat(Shape{Alert: true}.packets(flight))
	want := append([]byte{0x15, flight[1], flight[2], 0, 2, 1, 90}, flight...)
	if !bytes.Equal(stream, want) {
		t.Fatalf("sent %x", stream[:16])
	}
}

func TestDoHByAddressSendsNoName(t *testing.T) {
	var seen atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"TTL":60,"data":"142.250.1.1"}]}`))
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		seen.Store(hello.ServerName)
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	endpoint := DoHEndpoint{URL: "https://dns.google/resolve", Addr: srv.Listener.Addr().String(), ServerName: "127.0.0.1"}
	if _, err := NewDoH([]DoHEndpoint{endpoint}, nil, pool)(context.Background(), "youtube.com"); err != nil {
		t.Fatal(err)
	}
	if name, ok := seen.Load().(string); !ok || name != "" {
		t.Fatalf("the wire carried the name %q", name)
	}
}
