package smartproxy

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func verifyingProxy(t *testing.T, history string, good ...string) (*Proxy, func() int) {
	t.Helper()
	var mu sync.Mutex
	asked := 0
	p, err := New(Config{Upstreams: PlainUpstreams(), HistoryFile: history, HistoryKey: "line",
		VerifyAddress: func(_ context.Context, address string) AddressVerdict {
			mu.Lock()
			asked++
			mu.Unlock()
			for _, g := range good {
				if g == address {
					return AddressWhole
				}
			}
			return AddressCut
		}})
	if err != nil {
		t.Fatal(err)
	}
	return p, func() int {
		mu.Lock()
		defer mu.Unlock()
		return asked
	}
}

func TestNothingIsCheckedUntilTheNetworkCuts(t *testing.T) {
	p, asked := verifyingProxy(t, "", "162.159.140.229")
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", nil)
	if got != "172.66.0.227" || asked() != 0 {
		t.Fatalf("%s after %d checks", got, asked())
	}
}

func TestACutNetworkUsesAnAddressThatCarriesTheWholeDownload(t *testing.T) {
	history := filepath.Join(t.TempDir(), "routes.json")
	p, _ := verifyingProxy(t, history, "146.75.48.159", "162.159.137.232")
	p.observeCut(context.Background(), "example.net", "443", "plain: no cutting", "151.101.240.159")
	ask := func(q *Proxy, name, address string) string {
		return q.verified(context.Background(), name, "443", address, nil)
	}
	if got := ask(p, "pbs.twimg.com", "151.101.240.159"); got != "146.75.48.159" {
		t.Fatalf("fastly %s", got)
	}
	if got := ask(p, "video.twimg.com", "146.75.120.158"); got != "146.75.48.159" {
		t.Fatalf("a good address was not shared with video: %s", got)
	}
	if got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", []string{"172.66.0.227", "162.159.137.232"}); got != "162.159.137.232" {
		t.Fatalf("cloudflare %s", got)
	}
	if got := ask(p, "api.x.com", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("a server outside the CDNs was replaced with %s", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		busy := len(p.verifying) + len(p.hunting)
		p.mu.Unlock()
		if busy == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("checks never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	again, asked := verifyingProxy(t, history)
	if got := ask(again, "abs.twimg.com", "151.101.0.159"); got != "146.75.48.159" || asked() != 0 {
		t.Fatalf("after a restart %s with %d checks", got, asked())
	}
}

func TestOtherAnswersForTheNameAreTried(t *testing.T) {
	p, _ := verifyingProxy(t, "", "162.159.140.229")
	p.observeCut(context.Background(), "api.x.com", "443", "plain: no cutting", "172.66.0.227")
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", []string{"172.66.0.227", "162.159.140.229"})
	if got != "162.159.140.229" {
		t.Fatalf("chose %s", got)
	}
}

func TestAVerifiedAddressIsRecheckedBeforeItIsBlamed(t *testing.T) {
	p, _ := verifyingProxy(t, "", "146.75.48.159")
	p.noteWhole("146.75.48.159")
	p.observeCut(context.Background(), "pbs.twimg.com", "443", "plain: no cutting", "146.75.48.159")
	if got := p.verified(context.Background(), "pbs.twimg.com", "443", "151.101.240.159", nil); got != "146.75.48.159" {
		t.Fatalf("chose %s", got)
	}
}

func probing(t *testing.T, cfg Config, verdict func(string) AddressVerdict) (*Proxy, func() int) {
	t.Helper()
	var mu sync.Mutex
	asked := 0
	cfg.Upstreams, cfg.HistoryKey = PlainUpstreams(), "line"
	if cfg.HistoryFile == "" {
		cfg.HistoryFile = filepath.Join(t.TempDir(), "routes.json")
	}
	cfg.VerifyAddress = func(_ context.Context, address string) AddressVerdict {
		mu.Lock()
		asked++
		mu.Unlock()
		return verdict(address)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p, func() int {
		mu.Lock()
		defer mu.Unlock()
		return asked
	}
}

func settle(t *testing.T, p *Proxy) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		busy := len(p.verifying) + len(p.hunting)
		p.mu.Unlock()
		if busy == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("checks never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func everything(v AddressVerdict) func(string) AddressVerdict {
	return func(string) AddressVerdict { return v }
}

func TestCloudflareSpareAddressesAreSampled(t *testing.T) {
	wide := netip.MustParsePrefix("188.114.96.0/20")
	p, asked := probing(t, Config{}, func(address string) AddressVerdict {
		if wide.Contains(netip.MustParseAddr(address)) {
			return AddressWhole
		}
		return AddressCut
	})
	p.observeCut(context.Background(), "api.x.com", "443", "plain: no cutting", "172.66.0.227")
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", nil)
	if !wide.Contains(netip.MustParseAddr(got)) {
		t.Fatalf("chose %s", got)
	}
	settle(t, p)
	if asked() > huntBudget+1 {
		t.Fatalf("%d checks", asked())
	}
}

func TestWarmingStopsEarlyAndIsNotRepeated(t *testing.T) {
	history := filepath.Join(t.TempDir(), "routes.json")
	p, asked := probing(t, Config{HistoryFile: history, DestinationFamily: "ipv4", Resolve: func(context.Context, string) ([]string, error) { return nil, nil }}, everything(AddressWhole))
	p.Warm(context.Background())
	settle(t, p)
	if asked() == 0 || asked() > 2*huntWidth {
		t.Fatalf("%d checks", asked())
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	again, later := probing(t, Config{HistoryFile: history, DestinationFamily: "ipv4", Resolve: func(context.Context, string) ([]string, error) { return nil, nil }}, everything(AddressWhole))
	again.Warm(context.Background())
	settle(t, again)
	if later() != 0 {
		t.Fatalf("%d checks on the next connect", later())
	}
}

func TestAWarmThatFindsNothingIsNotRepeatedAtOnce(t *testing.T) {
	history := filepath.Join(t.TempDir(), "routes.json")
	p, asked := probing(t, Config{HistoryFile: history, DestinationFamily: "ipv4", Resolve: func(context.Context, string) ([]string, error) { return nil, nil }}, everything(AddressDead))
	p.Warm(context.Background())
	settle(t, p)
	if asked() == 0 || asked() > 2*huntBudget {
		t.Fatalf("%d checks", asked())
	}
	p.mu.Lock()
	cutting := p.cutting
	p.mu.Unlock()
	if !cutting.IsZero() {
		t.Fatal("addresses that never answered were taken for a cutting network")
	}
	if err := p.SaveHistory(); err != nil {
		t.Fatal(err)
	}
	again, later := probing(t, Config{HistoryFile: history, DestinationFamily: "ipv4", Resolve: func(context.Context, string) ([]string, error) { return nil, nil }}, everything(AddressDead))
	again.Warm(context.Background())
	settle(t, again)
	if later() != 0 {
		t.Fatalf("%d checks on the next connect", later())
	}
}

func TestDownloadsThatStopPartwayTurnCheckingOn(t *testing.T) {
	p, _ := probing(t, Config{DestinationFamily: "ipv4", Resolve: func(context.Context, string) ([]string, error) { return nil, nil }}, everything(AddressCut))
	p.Warm(context.Background())
	settle(t, p)
	p.mu.Lock()
	defer p.mu.Unlock()
	if !time.Now().Before(p.cutting) {
		t.Fatal("two stalled downloads did not turn checking on")
	}
}

func TestAHealthyIPv6LineIsNotWarmed(t *testing.T) {
	cfg := Config{PreferIPv6: true, IPv6Routable: func() bool { return true }, IPv6Healthy: func(context.Context) bool { return true }}
	p, asked := probing(t, cfg, everything(AddressWhole))
	p.Warm(context.Background())
	settle(t, p)
	if asked() != 0 {
		t.Fatalf("%d checks", asked())
	}
	cfg.IPv6Healthy = func(context.Context) bool { return false }
	broken, checks := probing(t, cfg, everything(AddressWhole))
	broken.Warm(context.Background())
	settle(t, broken)
	if checks() == 0 {
		t.Fatal("a broken IPv6 line was not warmed")
	}
}

func TestAnAddressFoundCutWhileWaitingIsNotUsed(t *testing.T) {
	p, _ := probing(t, Config{}, func(address string) AddressVerdict {
		if address == "162.159.140.229" {
			return AddressUnknown
		}
		return AddressCut
	})
	p.mu.Lock()
	p.cutting = time.Now().Add(time.Hour)
	p.mu.Unlock()
	got := p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", []string{"172.66.0.227", "162.159.140.229"})
	if got != "162.159.140.229" {
		t.Fatalf("chose %s", got)
	}
}

func TestAProbeThatRanOutOfTimeBlamesNobody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, address := range []string{"151.101.0.158", "188.114.96.1"} {
		if verdict := VerifyAddress(ctx, address); verdict != AddressUnknown {
			t.Fatalf("%s: %d", address, verdict)
		}
	}
}

func TestALongDownloadIsRememberedWhileStillOpen(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	calls := 0
	watch := &recordWatch{Conn: near, wait: time.Second, whole: func() { calls++ }}
	go func() {
		record := append([]byte{23, 3, 3, 64, 0}, make([]byte, 16384)...)
		for range 40 {
			if _, err := far.Write(record); err != nil {
				return
			}
		}
	}()
	buffer := make([]byte, 32<<10)
	for watch.read < wholeBytes+32<<10 {
		if _, err := watch.Read(buffer); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("noted %d times", calls)
	}
	p, _ := probing(t, Config{}, everything(AddressUnknown))
	p.noteWhole("142.250.1.1")
	p.noteWhole("2a04:4e42::158")
	p.noteWhole("151.101.0.158")
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.wholeAddresses) != 1 {
		t.Fatalf("kept %v", p.wholeAddresses)
	}
}

func TestOnlyNamesThatNeededATrickVouchForAnAddress(t *testing.T) {
	ups := append(PlainUpstreams(), Upstream{Name: "cutting", LocalDNS: true, Send: SendNewerRecord})
	p, err := New(Config{Upstreams: ups})
	if err != nil {
		t.Fatal(err)
	}
	if p.trickRoute("plain: no cutting") || !p.trickRoute("cutting") {
		t.Fatal("an unfiltered download says nothing about a filtered name")
	}
}

func TestProbesAskForAFilteredName(t *testing.T) {
	for _, target := range downloadProbes {
		parsed, err := url.Parse(target)
		if err != nil || !servedByAnyFastly(parsed.Hostname()) {
			t.Fatalf("%s passes addresses that cut filtered names", target)
		}
	}
}

func TestANetworkThatCutsEverythingIsNotSampledAgain(t *testing.T) {
	p, asked := probing(t, Config{}, everything(AddressCut))
	p.observeCut(context.Background(), "api.x.com", "443", "plain: no cutting", "172.66.0.227")
	settle(t, p)
	first := asked()
	for range 5 {
		p.verified(context.Background(), "api.x.com", "443", "172.66.0.227", nil)
		settle(t, p)
	}
	if asked() > first+1 {
		t.Fatalf("%d more checks after a hunt that found nothing", asked()-first)
	}
}
