package connectiondns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"io"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TestNormalizeRemoteAcceptsAddressesAndDoH(t *testing.T) {
	for raw, want := range map[string]string{
		"1.1.1.1":                        "1.1.1.1:53",
		"https://Dns.Example/dns-query":  "https://dns.example/dns-query",
		"HTTPS://dns.example":            "https://dns.example/dns-query",
		"https://1.1.1.1:8443/x":         "https://1.1.1.1:8443/x",
		"https://user:pass@dns.example/": "",
		"http://dns.example/dns-query":   "",
		"dns.example":                    "",
		"https://":                       "",
	} {
		got, err := NormalizeRemote(raw)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", raw, got, err)
		}
	}
}

func TestHostMappingsAnswerWithoutAskingAnyServer(t *testing.T) {
	hosts := Hosts{"home.test": {netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}}
	refuse := errors.New("asked a server")
	exchange := hosts.Exchange(func(context.Context, []byte) ([]byte, error) { return nil, refuse })
	lookup := lookupThrough(exchange)
	ips, err := lookup(context.Background(), "ip", "HOME.test")
	if err != nil || len(ips) != 2 || ips[0].String() != "192.0.2.7" || ips[1].String() != "2001:db8::7" {
		t.Fatalf("%v, %v", ips, err)
	}
	if _, err := lookup(context.Background(), "ip", "sub.home.test"); !errors.Is(err, refuse) {
		t.Fatalf("a mapping leaked to another name: %v", err)
	}
	next := func(context.Context, string) ([]string, error) { return nil, refuse }
	for v6, want := range map[bool]string{false: "192.0.2.7", true: "2001:db8::7"} {
		got, err := hosts.Resolver(next, v6)(context.Background(), "home.test.")
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("%v, %v", got, err)
		}
	}
}

func TestDoHRemoteServerIsUsedForNamesAndPackets(t *testing.T) {
	asked := 0
	answers := Hosts{"site.test": {netip.MustParseAddr("203.0.113.9")}}.Exchange(func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("unknown name")
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		query, _ := io.ReadAll(r.Body)
		response, err := answers(r.Context(), query)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer server.Close()
	SetRoots(server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	defer SetRoots(nil)
	remote, err := NormalizeRemote("https://" + server.Listener.Addr().String() + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	dial := smartproxy.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	exchange, closeIdle, err := newRemoteExchange(remote, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdle()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupThrough(exchange)(ctx, "ip4", "site.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.9" || asked == 0 {
		t.Fatalf("%v, %v, %d", ips, err, asked)
	}
	lookup, closeLookup, err := DirectLookup(remote)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLookup()
	direct, err := lookup(ctx, "ip4", "site.test")
	if err != nil || len(direct) != 1 || direct[0].String() != "203.0.113.9" {
		t.Fatalf("%v, %v", direct, err)
	}
}
