package smartproxy

import (
	"context"
	"testing"
)

func ipv6Proxy(t *testing.T, routable bool, answers ...string) (*Proxy, *int) {
	t.Helper()
	asked := 0
	p, err := New(Config{
		Upstreams:    PlainUpstreams(),
		PreferIPv6:   true,
		IPv6Routable: func() bool { return routable },
		Resolve6: func(context.Context, string) ([]string, error) {
			asked++
			return answers, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, &asked
}

func TestIPv6IsPreferredForForeignNames(t *testing.T) {
	p, asked := ipv6Proxy(t, true, "2001:4188:2:600:10:10:34:36", "2a03:2880:f003::1")
	ask := func(name, four string) string { return p.preferIPv6(context.Background(), name, "443", four) }
	for range 2 {
		if got := ask("www.instagram.com", "157.240.0.174"); got != "2a03:2880:f003::1" {
			t.Fatalf("published address %q", got)
		}
	}
	if *asked != 1 {
		t.Fatalf("asked %d times", *asked)
	}
	if got := ask("video.twimg.com", "146.75.0.158"); got != "2a04:4e42::158" {
		t.Fatalf("anycast address %q", got)
	}
	for _, name := range []string{"www.digikala.com", "www.irna.ir", "157.240.0.174", "printer.local"} {
		if got := ask(name, "157.240.0.174"); got != "" {
			t.Fatalf("%s was sent to %s", name, got)
		}
	}
	if got := p.preferIPv6(context.Background(), "video.twimg.com", "80", "146.75.0.158"); got != "" {
		t.Fatalf("plain HTTP was sent to %s", got)
	}
}

func TestANetworkWithoutIPv6IsNotAskedAnything(t *testing.T) {
	p, asked := ipv6Proxy(t, false, "2a03:2880:f003::1")
	if got := p.preferIPv6(context.Background(), "www.instagram.com", "443", "157.240.0.174"); got != "" || *asked != 0 {
		t.Fatalf("%q after %d questions", got, *asked)
	}
}

func TestAnycastIsOnlyUsedWhereItWasVerified(t *testing.T) {
	if got := anycastIPv6("www.reddit.com", "151.101.1.140"); got != nil {
		t.Fatalf("guessed %v", got)
	}
	if got := anycastIPv6("abs.twimg.com", "172.66.0.227"); got != nil {
		t.Fatalf("guessed %v", got)
	}
}

func TestACutOrDeadIPv6FallsBackToIPv4(t *testing.T) {
	p, _ := ipv6Proxy(t, true)
	ask := func() string {
		return p.preferIPv6(context.Background(), "video.twimg.com", "443", "146.75.0.158")
	}
	p.observeCut(context.Background(), "video.twimg.com", "443", "plain: no cutting", "2a04:4e42::158")
	if got := ask(); got != "2a04:4e42:200::158" {
		t.Fatalf("after one cut %q", got)
	}
	for range ipv6NameFailures {
		p.noteIPv6("video.twimg.com", "2a04:4e42:200::158", false)
	}
	if got := ask(); got != "" {
		t.Fatalf("still offered %s", got)
	}
}

func TestIPv6ThatStopsAnsweringIsLeftAlone(t *testing.T) {
	p, _ := ipv6Proxy(t, true)
	for i := range ipv6GlobalFailures {
		p.noteIPv6(string(rune('a'+i))+".twimg.com", "2a04:4e42::158", false)
	}
	if got := p.preferIPv6(context.Background(), "video.twimg.com", "443", "146.75.0.158"); got != "" {
		t.Fatalf("still offered %s", got)
	}
}

func TestDirectConnectionsAreCountedByFamily(t *testing.T) {
	p, _ := ipv6Proxy(t, true)
	for _, address := range []string{"2a04:4e42::158", "146.75.0.158", "127.0.0.1", ""} {
		p.countFamily(address)
	}
	if got := p.FamilySummary(); got != (IPFamilyCounts{IPv6: 1, IPv4: 1}) {
		t.Fatalf("counts %+v", got)
	}
}
