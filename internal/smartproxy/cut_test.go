package smartproxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestADownloadCutInsideARecordMovesTheSiteToAnotherRoute(t *testing.T) {
	partial := append(append([]byte(nil), serverHello...), 0x17, 0x03, 0x03, 0x03, 0xe8, 'a', 'b')
	whole := append(append([]byte(nil), serverHello...), 0x17, 0x03, 0x03, 0x00, 0x02, 'o', 'k')
	cut := serve(t, func(c net.Conn) { _, _ = c.Write(partial); time.Sleep(5 * time.Second) })
	good := serve(t, func(c net.Conn) { _, _ = c.Write(whole); time.Sleep(200 * time.Millisecond) })
	p, addr := startProxy(t, []Upstream{
		{Name: "cut", Dial: dialTo(cut, nil), Rank: 0},
		{Name: "good", Dial: dialTo(good, nil), Rank: 1},
	})
	p.cfg.CutTimeout = 300 * time.Millisecond
	fetch := func() (int, time.Duration) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if err := socksConnect(c, "site.example", "443"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(clientHello()); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		got, _ := io.ReadAll(c)
		return len(got), time.Since(began)
	}
	if n, took := fetch(); n != len(partial) || took > 2*time.Second {
		t.Fatalf("cut download: %d bytes, closed after %v", n, took)
	}
	if n, _ := fetch(); n != len(whole) {
		t.Fatalf("next connection got %d bytes, want %d", n, len(whole))
	}
}

func TestRecordWatchFollowsRecordsSplitAcrossReads(t *testing.T) {
	w := &recordWatch{}
	stream := []byte{0x16, 3, 3, 0, 3, 1, 2, 3, 0x17, 3, 3, 0, 2, 4, 5}
	for i, b := range stream {
		w.track([]byte{b})
		boundary := i == 7 || i == len(stream)-1
		if w.midRecord() == boundary {
			t.Fatalf("after byte %d midRecord=%v", i, w.midRecord())
		}
	}
}

func TestACutServerAddressIsReplacedByAnotherOfTheSameNetwork(t *testing.T) {
	var dialled []string
	var mu sync.Mutex
	partial := append(append([]byte(nil), serverHello...), 0x17, 0x03, 0x03, 0x03, 0xe8, 'a')
	whole := append(append([]byte(nil), serverHello...), 0x17, 0x03, 0x03, 0x00, 0x02, 'o', 'k')
	cut := serve(t, func(c net.Conn) { _, _ = c.Write(partial); time.Sleep(3 * time.Second) })
	good := serve(t, func(c net.Conn) { _, _ = c.Write(whole); time.Sleep(200 * time.Millisecond) })
	up := Upstream{Name: "direct", LocalDNS: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, address)
		mu.Unlock()
		if address == "104.24.4.6:443" {
			return dialTo(cut, nil)(ctx, network, address)
		}
		return dialTo(good, nil)(ctx, network, address)
	}}
	p, addr := startProxy(t, []Upstream{up})
	p.cfg.CutTimeout = 300 * time.Millisecond
	var probed sync.Map
	p.cfg.ProbeEdge = func(_ context.Context, address string) bool {
		probed.Store(address, true)
		return false
	}
	p.cfg.Resolve = func(context.Context, string) ([]string, error) { return []string{"104.24.4.6"}, nil }
	for i, want := range []int{len(partial), len(whole)} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if err := socksConnect(c, "site.example", "443"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(clientHello()); err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(c)
		c.Close()
		if len(got) != want {
			t.Fatalf("connection %d got %d bytes, want %d", i, len(got), want)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if last := dialled[len(dialled)-1]; last != net.JoinHostPort(cloudflareEdges[0], "443") {
		t.Fatalf("dialled %v", dialled)
	}
}

func TestOtherEdgesStayInsideTheSameNetwork(t *testing.T) {
	if got := otherEdges("192.0.2.1"); got != nil {
		t.Fatalf("unknown network got %v", got)
	}
	if got := otherEdges("140.248.148.81"); len(got) != len(fastlyBlocks) || got[0] != "146.75.0.81" {
		t.Fatalf("fastly edges %v", got)
	}
	if got := otherEdges(cloudflareEdges[0]); len(got) != len(cloudflareEdges)-1 {
		t.Fatalf("cloudflare edges %v", got)
	}
}

func TestSampledEdgesAreCloudflareAddresses(t *testing.T) {
	for _, address := range sampleEdges(100) {
		ip, err := netip.ParseAddr(address)
		if err != nil || !isCloudflare(ip) {
			t.Fatalf("sampled %q", address)
		}
	}
}

func TestACutIsRememberedAcrossRestarts(t *testing.T) {
	cfg := Config{Upstreams: PlainUpstreams(), HistoryFile: filepath.Join(t.TempDir(), "routes.json"), HistoryKey: "line"}
	first, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first.observeCut(context.Background(), "site.example", "443", "plain: no cutting", "")
	if err := first.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	second, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second.mu.Lock()
	defer second.mu.Unlock()
	if m := second.memoryLocked("site.example", "443"); m == nil || m.cuts != 1 {
		t.Fatalf("restored %+v", m)
	}
}

func TestACutRotatesBetweenTheResolvedAddresses(t *testing.T) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	addresses := []string{"192.0.2.1", "192.0.2.2"}
	if got := p.edgeFor(context.Background(), "site.example", "443", addresses); got != addresses[0] {
		t.Fatalf("first dial %s", got)
	}
	p.observeCut(context.Background(), "site.example", "443", "plain: no cutting", addresses[0])
	first := p.edgeFor(context.Background(), "site.example", "443", addresses)
	p.observeStall(context.Background(), "site.example", "443", "plain: no cutting")
	if second := p.edgeFor(context.Background(), "site.example", "443", addresses); second == first {
		t.Fatalf("address not rotated: %s then %s", first, second)
	}
}

func TestACutAddressIsSwappedForTheNameEvenWhenTheClientDialsByAddress(t *testing.T) {
	var dialed []string
	route := Upstream{Name: "self: test", Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}}
	p, err := New(Config{Upstreams: []Upstream{route}})
	if err != nil {
		t.Fatal(err)
	}
	const bad = "146.75.120.158"
	ctx := context.WithValue(context.Background(), dialAddrKey{}, bad)
	connect := func() string {
		conn, err := p.dial(ctx, p.ups[0], "video.twimg.com", "443")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		return dialed[len(dialed)-1]
	}
	if got := connect(); got != bad+":443" {
		t.Fatalf("first dial %s", got)
	}
	p.observeCut(context.Background(), "video.twimg.com", "443", "self: test", bad)
	second := connect()
	if second == bad+":443" {
		t.Fatal("the cut address was dialled again")
	}
	p.observeCut(context.Background(), "video.twimg.com", "443", "self: test", strings.TrimSuffix(second, ":443"))
	if third := connect(); third == second {
		t.Fatalf("a second cut kept %s", third)
	}
}

func TestAnAddressThatCutOneNameIsSkippedForTheOthers(t *testing.T) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	const bad = "146.75.120.158"
	p.observeCut(context.Background(), "video.twimg.com", "443", "plain: no cutting", bad)
	if got := p.edgeFor(context.Background(), "other.example", "443", []string{bad}); got == bad {
		t.Fatal("another name was sent to the address that had just cut")
	}
	if got := p.edgeFor(context.Background(), "third.example", "443", []string{"146.75.120.159"}); got != "146.75.120.159" {
		t.Fatalf("a neighbouring address was penalised: %s", got)
	}
	seen := p.edgeFor(context.Background(), "video.twimg.com", "443", []string{bad})
	p.observeCut(context.Background(), "video.twimg.com", "443", "plain: no cutting", bad)
	if got := p.edgeFor(context.Background(), "video.twimg.com", "443", []string{bad}); got != seen {
		t.Fatalf("a late cut from the old address moved the name from %s to %s", seen, got)
	}
}

func TestACutAddressIsUsedAgainAfterItsPenalty(t *testing.T) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	const address = "151.101.0.158"
	p.cutAddresses = map[string]time.Time{address: time.Now().Add(-time.Second)}
	if got := p.edgeFor(context.Background(), "video.twimg.com", "443", []string{address}); got != address {
		t.Fatalf("an expired penalty still moved the name to %s", got)
	}
}

func TestAFastlyNameKeepsAServerThatWorks(t *testing.T) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(name, address string) string {
		return p.edgeFor(context.Background(), name, "443", []string{address})
	}
	p.observeCut(context.Background(), "pbs.twimg.com", "443", "plain: no cutting", "151.101.0.159")
	if got := ask("pbs.twimg.com", "146.75.0.159"); got != "146.75.0.159" {
		t.Fatalf("a cut on another server moved the name off the DNS answer to %s", got)
	}
	p.observeCut(context.Background(), "video.twimg.com", "443", "plain: no cutting", "146.75.0.158")
	proven := ask("video.twimg.com", "146.75.0.158")
	if proven != "151.101.0.158" {
		t.Fatalf("first replacement %s", proven)
	}
	p.cutAddresses["146.75.0.158"] = time.Now().Add(-time.Second)
	if got := ask("video.twimg.com", "146.75.0.158"); got != proven {
		t.Fatalf("the name went back from %s to %s", proven, got)
	}
}

func TestAServerThatPassedALargeDownloadIsTriedFirst(t *testing.T) {
	p, err := New(Config{Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	p.noteWhole("146.75.112.159")
	p.observeCut(context.Background(), "pbs.twimg.com", "443", "plain: no cutting", "146.75.48.159")
	ask := func() string {
		return p.edgeFor(context.Background(), "pbs.twimg.com", "443", []string{"146.75.48.159"})
	}
	if got := ask(); got != "146.75.112.159" {
		t.Fatalf("the proven server was not tried first: %s", got)
	}
	p.observeCut(context.Background(), "pbs.twimg.com", "443", "plain: no cutting", "146.75.112.159")
	if got := ask(); got == "146.75.112.159" {
		t.Fatal("a proven server that cut was tried again")
	}
}
