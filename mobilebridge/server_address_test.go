package mobilebridge

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/serverlist"
)

func parsedServer(t *testing.T, link string) serverlist.Server {
	t.Helper()
	server, err := serverlist.ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func waitForEnd(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestABlockedCDNAddressIsReplacedQuickly(t *testing.T) {
	var asked atomic.Value
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.Host + r.URL.Path + r.Header.Get("Upgrade"))
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer edge.Close()
	wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer wrong.Close()
	blocked := netip.MustParseAddr("104.24.4.6")
	var count atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, blocked.String()) {
			return waitForEnd(ctx)
		}
		target := wrong.Listener.Addr().String()
		if count.Add(1) > 12 {
			target = edge.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	server := parsedServer(t, "vless://"+serverTestID+"@cdn.example.com:80?type=ws&path=%2Fws&host=cdn.example.com#One")
	began := time.Now()
	got, err := findAddress(t.Context(), dial, server, planAddresses(server, []netip.Addr{blocked}, nil))
	if err != nil || !got.IsValid() || got.Addr() == blocked {
		t.Fatal(got, err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("took %v", took)
	}
	if asked.Load() != "cdn.example.com/wswebsocket" {
		t.Fatal(asked.Load())
	}
	if list := knownEdges.list(); len(list) == 0 || list[0] != got.Addr() {
		t.Fatalf("the working address was not remembered: %v", list)
	}
}

func TestAnAddressWithAForeignCertificateIsRefused(t *testing.T) {
	impostor := httptest.NewTLSServer(http.NotFoundHandler())
	defer impostor.Close()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, impostor.Listener.Addr().String())
	}
	server := parsedServer(t, "vless://"+serverTestID+"@cdn.example.org:443?type=ws&security=tls&sni=cdn.example.org#One")
	if got, _ := findAddress(t.Context(), dial, server, planAddresses(server, []netip.Addr{netip.MustParseAddr("104.24.4.6")}, nil)); got.IsValid() {
		t.Fatalf("accepted %v", got)
	}
}

func TestOnlyTheOwnAddressesOfAnOrdinaryServerAreTried(t *testing.T) {
	good, dead := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	var mu sync.Mutex
	seen := map[string]bool{}
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		mu.Lock()
		seen[address] = true
		mu.Unlock()
		if strings.HasPrefix(address, good.String()) {
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			return near, nil
		}
		return waitForEnd(ctx)
	}
	server := parsedServer(t, "ss://YWVzLTI1Ni1nY206cGFzcw@two.example.com:8388#Two")
	if got, err := findAddress(t.Context(), dial, server, planAddresses(server, []netip.Addr{dead, good}, nil)); err != nil || got.Addr() != good {
		t.Fatal(got, err)
	}
	if len(seen) != 2 {
		t.Fatalf("tried %v", seen)
	}
	if got, _ := findAddress(t.Context(), dial, server, planAddresses(server, []netip.Addr{dead}, nil)); got.IsValid() {
		t.Fatal("a single address needs no search")
	}
}

func TestFoundAddressesAreRemembered(t *testing.T) {
	dir := t.TempDir()
	want := netip.MustParseAddrPort("104.16.1.1:443")
	if err := saveAddresses(dir, map[string]netip.AddrPort{"a": want}); err != nil {
		t.Fatal(err)
	}
	if got := loadSavedAddresses(dir)["a"]; got != want {
		t.Fatal(got)
	}
}

func TestDialMovesOnFromASilentAddress(t *testing.T) {
	dead, good := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		if strings.HasPrefix(address, good.String()) {
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			return near, nil
		}
		return waitForEnd(ctx)
	}
	began := time.Now()
	conn, err := raceDial(t.Context(), dial, "tcp", []netip.Addr{dead, good}, "22")
	if err != nil || time.Since(began) > time.Second {
		t.Fatal(err, time.Since(began))
	}
	conn.Close()
	refused := errors.New("refused")
	if _, err := raceDial(t.Context(), func(context.Context, string, string) (net.Conn, error) { return nil, refused }, "tcp", []netip.Addr{dead, good}, "22"); !errors.Is(err, refused) {
		t.Fatal(err)
	}
}

func TestADeadRelayIsReplacedByTheEdgeBehindItsName(t *testing.T) {
	relay, edge := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("104.18.1.1")
	server := parsedServer(t, "vless://"+serverTestID+"@192.0.2.9:40443?type=ws&security=tls&sni=worker.example.com#Relay")
	plan := planAddresses(server, []netip.Addr{relay}, []netip.Addr{edge})
	if !plan.cdn || plan.own[0].String() != "192.0.2.9:40443" || plan.edges[0].String() != "104.18.1.1:443" {
		t.Fatalf("%+v", plan)
	}
	if plan := planAddresses(server, []netip.Addr{relay}, []netip.Addr{netip.MustParseAddr("192.0.2.10")}); plan.cdn {
		t.Fatal("a server outside the CDN must keep its own address")
	}
}

func TestAServerOverItsLimitIsNamedWithoutASearch(t *testing.T) {
	var asked atomic.Int32
	spent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer spent.Close()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, spent.Listener.Addr().String())
	}
	server := parsedServer(t, "vless://"+serverTestID+"@104.24.4.6:80?type=ws&host=cdn.example.com#Spent")
	_, err := findAddress(t.Context(), dial, server, planAddresses(server, []netip.Addr{netip.MustParseAddr("104.24.4.6")}, nil))
	if err == nil || !strings.Contains(err.Error(), "limit") || asked.Load() > 2*addressWorkers {
		t.Fatal(err, asked.Load())
	}
}

func TestMeasuredEdgesAreTriedBeforeSamples(t *testing.T) {
	var book addressBook
	working := netip.MustParseAddr("104.24.4.9")
	book.add(working)
	book.offer([]string{"104.24.4.6", "broken", working.String(), "104.24.4.7"})
	want := []netip.Addr{working, netip.MustParseAddr("104.24.4.6"), netip.MustParseAddr("104.24.4.7")}
	if got := book.list(); !slices.Equal(got, want) {
		t.Fatal(got)
	}
}
