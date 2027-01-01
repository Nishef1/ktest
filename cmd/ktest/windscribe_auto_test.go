package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestWindscribeIsRecognizedInsideTheOrdinaryModes(t *testing.T) {
	for host, want := range map[string]bool{"api.windscribe.com": true, "WINDSCRIBE.com.": true, "assets.totallyacdn.com": true, "notwindscribe.com": false, "example.com": false} {
		if windscribeName(host) != want {
			t.Errorf("%s", host)
		}
	}
	proxy, err := smartproxy.New(smartproxy.Config{Upstreams: smartproxy.DesyncUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	sites, carriers := make(chan string, 4), make(chan string, 4)
	site := func(_ context.Context, host, _ string) (net.Conn, error) {
		sites <- host
		client, server := net.Pipe()
		go io.Copy(io.Discard, server)
		return client, nil
	}
	o := defaultConnectOptions(t.TempDir())
	auto := newWindscribeAuto(t.Context(), o, proxy, site, smartproxy.Config{})
	fetched := 0
	auto.fetch = func() { fetched++ }
	auto.bridge.candidates = func(host string) []wsCarrier {
		return []wsCarrier{{name: "test", open: func(context.Context, string, string) (net.Conn, error) {
			carriers <- host
			return nil, io.EOF
		}}}
	}
	for _, host := range []string{"example.com", "198.51.100.77"} {
		if _, err := auto.Dial(t.Context(), host, "443"); err != nil || <-sites != host {
			t.Fatal(host, err)
		}
	}
	if fetched != 0 {
		t.Fatal("the node list was requested without Windscribe")
	}
	if _, err := auto.Dial(t.Context(), "api.windscribe.com", "443"); err != nil || fetched != 1 {
		t.Fatal(err, fetched)
	}
	<-sites
	if err := auto.bridge.catalog.replace("global", []byte(globalNodeFixture), time.Now()); err != nil {
		t.Fatal(err)
	}
	conn, err := auto.Dial(t.Context(), "203.0.113.100", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go conn.Write([]byte{0, 14, 0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0})
	select {
	case host := <-carriers:
		if host != "203.0.113.100" {
			t.Fatal(host)
		}
	case <-sites:
		t.Fatal("a VPN server was sent over the ordinary site path")
	case <-time.After(5 * time.Second):
		t.Fatal("no Windscribe carrier was tried")
	}
	if fetched != 1 {
		t.Fatal(fetched)
	}
}
