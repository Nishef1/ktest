package smartproxy

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBogusCoversBlockPageAndReservedRanges(t *testing.T) {
	for _, s := range []string{"10.10.34.35", "192.168.1.1", "127.0.0.1", "0.0.0.0", "169.254.1.1", "100.64.0.1", "224.0.0.1", "240.0.0.1", "fe80::1", "::1"} {
		if !Bogus(net.ParseIP(s)) {
			t.Errorf("%s must be treated as bogus", s)
		}
	}
	for _, s := range []string{"142.250.185.78", "104.16.248.249", "2a00:1450:4001:81b::200e"} {
		if Bogus(net.ParseIP(s)) {
			t.Errorf("%s is a normal public address", s)
		}
	}
}

func systemWith(answers map[string][]string) func(context.Context, string, string) ([]net.IP, error) {
	return func(_ context.Context, _ string, host string) ([]net.IP, error) {
		var out []net.IP
		for _, s := range answers[host] {
			out = append(out, net.ParseIP(s))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
}

func TestTrustedUsesCleanSystemAnswerWithoutEncryptedDNS(t *testing.T) {
	var dohCalls atomic.Int32
	doh := func(context.Context, string) ([]string, error) { dohCalls.Add(1); return nil, errors.New("unused") }
	r := NewTrusted(TrustedOptions{System: systemWith(map[string][]string{"example.org": {"93.184.216.34"}}), DoH: doh})
	ips, err := r(context.Background(), "example.org")
	if err != nil || len(ips) != 1 || ips[0] != "93.184.216.34" || dohCalls.Load() != 0 {
		t.Fatalf("ips=%v err=%v doh=%d", ips, err, dohCalls.Load())
	}
}

func TestTrustedDiscardsPoisonedAnswerAndAsksEncryptedDNS(t *testing.T) {
	sys := systemWith(map[string][]string{"www.example.org": {"10.10.34.35"}})
	doh := func(context.Context, string) ([]string, error) { return []string{"198.18.0.5"}, nil }
	r := NewTrusted(TrustedOptions{System: sys, DoH: doh})
	ips, err := r(context.Background(), "www.example.org")
	if err != nil || len(ips) != 1 || ips[0] != "198.18.0.5" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
}

func TestTrustedFallsBackToGoogleFrontEndForGoogleNames(t *testing.T) {
	sys := systemWith(map[string][]string{
		"www.youtube.com": {"10.10.34.36"},
		"www.google.com":  {"142.250.185.100"},
	})
	broken := func(context.Context, string) ([]string, error) { return nil, errors.New("filtered") }
	r := NewTrusted(TrustedOptions{System: sys, DoH: broken})
	ips, err := r(context.Background(), "www.youtube.com")
	if err != nil || len(ips) != 1 || ips[0] != "142.250.185.100" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
	sys2 := systemWith(map[string][]string{"blocked.example": {"10.10.34.37"}, "www.google.com": {"142.250.185.100"}})
	r2 := NewTrusted(TrustedOptions{System: sys2, DoH: broken})
	if _, err := r2(context.Background(), "blocked.example"); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("expected ErrPoisoned, got %v", err)
	}
}

func TestTrustedSkipsFilteredEncryptedDNSAfterRepeatedFailures(t *testing.T) {
	var calls atomic.Int32
	doh := func(context.Context, string) ([]string, error) { calls.Add(1); return nil, errors.New("filtered") }
	sys := systemWith(map[string][]string{})
	r := NewTrusted(TrustedOptions{System: sys, DoH: doh})
	for _, h := range []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"} {
		_, _ = r(context.Background(), h)
	}
	if calls.Load() != 3 {
		t.Fatalf("encrypted DNS asked %d times; must stop after 3 consecutive failures", calls.Load())
	}
}

func TestTrustedReopensEncryptedDNSWhenANewTransportAppears(t *testing.T) {
	var calls atomic.Int32
	var generation atomic.Uint64
	doh := func(context.Context, string) ([]string, error) { calls.Add(1); return nil, errors.New("filtered") }
	r := NewTrusted(TrustedOptions{System: systemWith(map[string][]string{}), DoH: doh, DoHGeneration: generation.Load})
	for _, h := range []string{"a.example", "b.example", "c.example", "d.example", "e.example"} {
		_, _ = r(context.Background(), h)
	}
	if calls.Load() != 3 {
		t.Fatalf("circuit did not open: %d calls", calls.Load())
	}
	generation.Store(1)
	_, _ = r(context.Background(), "f.example")
	if calls.Load() != 4 {
		t.Fatalf("new transport did not reopen encrypted DNS: %d calls", calls.Load())
	}
}

func TestExitCarriersTrackOnlyDNSCapableExits(t *testing.T) {
	p, err := New(Config{Upstreams: []Upstream{{Name: "plain", Addr: "127.0.0.1:1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if addrs, g := p.ExitCarriers(); len(addrs) != 0 || g != 0 {
		t.Fatalf("plain upstream counted as exit: %v %d", addrs, g)
	}
	if err := p.Add(Upstream{Name: "warp", Addr: "127.0.0.1:2", Exit: true}); err != nil {
		t.Fatal(err)
	}
	addrs, g := p.ExitCarriers()
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:2" || g == 0 {
		t.Fatalf("exit not reported: %v %d", addrs, g)
	}
	p.Remove("warp")
	if addrs, g2 := p.ExitCarriers(); len(addrs) != 0 || g2 == g {
		t.Fatalf("removal did not change the inventory: %v %d", addrs, g2)
	}
}

func TestAFilteringResolverKeepsItsBlocksButNotTheNetworksHijack(t *testing.T) {
	answers := map[string]string{"ads.example": "0.0.0.0", "video.example": "10.10.34.36"}
	resolve := NewTrusted(TrustedOptions{
		Filtering: true,
		System: func(_ context.Context, _, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP(answers[host])}, nil
		},
		DoH: func(context.Context, string) ([]string, error) { return []string{"142.250.1.1"}, nil },
	})
	if ips, err := resolve(context.Background(), "ads.example"); !errors.Is(err, ErrFiltered) {
		t.Fatalf("filtered name resolved: %v %v", ips, err)
	}
	if ips, err := resolve(context.Background(), "video.example"); err != nil || ips[0] != "142.250.1.1" {
		t.Fatalf("hijacked name: %v %v", ips, err)
	}
}

func TestAPoisonedAnswerAlwaysAsksEncryptedDNS(t *testing.T) {
	var calls atomic.Int32
	doh := func(context.Context, string) ([]string, error) { calls.Add(1); return nil, errors.New("reset") }
	r := NewTrusted(TrustedOptions{
		System: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("10.10.34.36")}, nil
		},
		DoH: doh,
	})
	for _, h := range []string{"a.example", "b.example", "c.example", "d.example", "e.example"} {
		_, _ = r(context.Background(), h)
	}
	if calls.Load() != 5 {
		t.Fatalf("encrypted DNS asked %d times for poisoned names", calls.Load())
	}
}

type askedDNS struct {
	mu     sync.Mutex
	system []string
	doh    []string
}

func (a *askedDNS) options(answer string, dohErr error) TrustedOptions {
	return TrustedOptions{
		System: func(_ context.Context, _, host string) ([]net.IP, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.system = append(a.system, host)
			if host == "blocked.example.com" {
				return []net.IP{net.ParseIP("10.10.34.36")}, nil
			}
			return []net.IP{net.ParseIP(answer)}, nil
		},
		DoH: func(_ context.Context, host string) ([]string, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.doh = append(a.doh, host)
			if dohErr != nil {
				return nil, dohErr
			}
			return []string{"93.184.216.34"}, nil
		},
	}
}

func TestAForgedAnswerMovesTheNetworkToEncryptedDNSFirst(t *testing.T) {
	asked := &askedDNS{}
	options := asked.options("203.0.114.7", nil)
	options.Forged = new(atomic.Bool)
	first, second := NewTrusted(options), NewTrusted(options)
	ask := func(resolve Resolver, host, want string) {
		t.Helper()
		got, err := resolve(context.Background(), host)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("%s resolved to %v, %v", host, got, err)
		}
	}
	ask(first, "before.example.com", "203.0.114.7")
	ask(first, "blocked.example.com", "93.184.216.34")
	ask(first, "after.example.com", "93.184.216.34")
	ask(second, "shared.example.com", "93.184.216.34")
	for _, domestic := range []string{"www.example.ir", "www.digikala.com", "router", "printer.lan"} {
		ask(first, domestic, "203.0.114.7")
	}
	want := []string{"before.example.com", "blocked.example.com", "www.example.ir", "www.digikala.com", "router", "printer.lan"}
	if !slices.Equal(asked.system, want) {
		t.Fatalf("the system resolver was asked for %v", asked.system)
	}
}

func TestAFilteringOrSilentAnswerDoesNotDistrustTheNetwork(t *testing.T) {
	for _, forged := range []string{"0.0.0.0", "127.0.0.1"} {
		asked := &askedDNS{}
		resolve := NewTrusted(asked.options(forged, nil))
		if _, err := resolve(context.Background(), "ad.example.com"); err != nil {
			t.Fatal(err)
		}
		if _, err := resolve(context.Background(), "next.example.com"); err != nil {
			t.Fatal(err)
		}
		if len(asked.system) != 2 {
			t.Fatalf("%s stopped the system resolver being asked: %v", forged, asked.system)
		}
	}
	asked := &askedDNS{}
	options := asked.options("203.0.114.7", nil)
	options.Filtering = true
	resolve := NewTrusted(options)
	_, _ = resolve(context.Background(), "blocked.example.com")
	if got, err := resolve(context.Background(), "next.example.com"); err != nil || got[0] != "203.0.114.7" {
		t.Fatalf("a chosen filtering resolver was bypassed: %v, %v", got, err)
	}
}

func TestTheSystemAnswerStillServesWhenEncryptedDNSFails(t *testing.T) {
	asked := &askedDNS{}
	options := asked.options("203.0.114.7", errors.New("unreachable"))
	options.Forged = new(atomic.Bool)
	options.Forged.Store(true)
	resolve := NewTrusted(options)
	got, err := resolve(context.Background(), "site.example.com")
	if err != nil || got[0] != "203.0.114.7" || len(asked.doh) != 1 {
		t.Fatalf("got %v, %v after %v", got, err, asked.doh)
	}
}

func TestTheIPv6BlockPageIsAForgedAnswer(t *testing.T) {
	if !Bogus(net.ParseIP("2001:4188:2:600:10:10:34:36")) {
		t.Fatal("the forged IPv6 answer passed as real")
	}
	if Bogus(net.ParseIP("2a04:4e42::159")) {
		t.Fatal("a real IPv6 address was called forged")
	}
}
