package smartproxy

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

const exitTestIPv6 = "2607:f8b0:4004:c1b::5b"

type askedTargets struct {
	mu    sync.Mutex
	hosts []string
}

func (a *askedTargets) list() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.hosts...)
}

func recordingSocks(t *testing.T, refuse string) (string, *askedTargets) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	asked := &askedTargets{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				host, _, err := socksRequest(c)
				if err != nil {
					return
				}
				asked.mu.Lock()
				asked.hosts = append(asked.hosts, host)
				asked.mu.Unlock()
				code := byte(0)
				if host == refuse {
					code = 1
				}
				_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String(), asked
}

func exitIPv6Proxy(t *testing.T, address string, capable bool, answers ...string) *Proxy {
	t.Helper()
	p, err := New(Config{
		Upstreams:    []Upstream{{Name: "warp", Addr: address, Exit: true, AIEligible: true, IPv6Exit: capable}},
		ExitRequired: func(string) bool { return true },
		FixedExit:    true,
		Resolve6: func(context.Context, string) ([]string, error) {
			return answers, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func dialThroughExit(t *testing.T, p *Proxy, host string) {
	t.Helper()
	conn, err := p.dial(context.Background(), p.ups[0], host, "443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestAWARPExitIsAskedForTheIPv6Address(t *testing.T) {
	address, asked := recordingSocks(t, "")
	p := exitIPv6Proxy(t, address, true, exitTestIPv6)
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	dialThroughExit(t, p, "www.youtube.com")
	if got := asked.list(); len(got) != 1 || got[0] != exitTestIPv6 {
		t.Fatalf("asked for %v", got)
	}
}

func TestAnIPv4DestinationUsesTheIPv6AddressOfTheNameItCameFrom(t *testing.T) {
	address, asked := recordingSocks(t, "")
	p := exitIPv6Proxy(t, address, true, exitTestIPv6)
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	p.resolved.learn("www.youtube.com", []net.IP{net.ParseIP("142.251.157.4")}, time.Now())
	dialThroughExit(t, p, "142.251.157.4")
	dialThroughExit(t, p, "142.251.157.99")
	if got := asked.list(); len(got) != 2 || got[0] != exitTestIPv6 || got[1] != "142.251.157.99" {
		t.Fatalf("asked for %v", got)
	}
}

func TestAnExitWithoutIPv6IsAskedForTheName(t *testing.T) {
	address, asked := recordingSocks(t, "")
	p := exitIPv6Proxy(t, address, false, exitTestIPv6)
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	dialThroughExit(t, p, "www.youtube.com")
	if got := asked.list(); len(got) != 1 || got[0] != "www.youtube.com" {
		t.Fatalf("asked for %v", got)
	}
}

func TestARefusedIPv6AddressFallsBackAndIsLeftAlone(t *testing.T) {
	address, asked := recordingSocks(t, exitTestIPv6)
	p := exitIPv6Proxy(t, address, true, exitTestIPv6)
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	dialThroughExit(t, p, "www.youtube.com")
	dialThroughExit(t, p, "www.youtube.com")
	want := []string{exitTestIPv6, "www.youtube.com", "www.youtube.com"}
	got := asked.list()
	if len(got) != len(want) {
		t.Fatalf("asked for %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("asked for %v", got)
		}
	}
}

func TestAConnectTheExitRefusesIsRemembered(t *testing.T) {
	address, _ := recordingSocks(t, "closed.example.com")
	p := exitIPv6Proxy(t, address, false)
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	dialThroughExit(t, p, "open.example.com")
	if at := LastCoreFailure(address); !at.IsZero() {
		t.Fatalf("a working connect was recorded as a failure at %v", at)
	}
	before := time.Now()
	if conn, err := p.dial(context.Background(), p.ups[0], "closed.example.com", "443"); err == nil {
		conn.Close()
		t.Fatal("the refused connect succeeded")
	}
	if at := LastCoreFailure(address); at.Before(before) {
		t.Fatalf("failure time %v", at)
	}
}

func TestAConnectTheExitNeverAnswersFailsCleanly(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	address := listener.Addr().String()
	p := exitIPv6Proxy(t, address, false)
	p.cfg.ConnectTimeout = 15 * time.Millisecond
	p.ups[0].verifiedUntil.Store(1<<63 - 1)
	var group sync.WaitGroup
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 10 {
				if conn, err := p.dial(context.Background(), p.ups[0], "silent.example.com", "443"); err == nil {
					conn.Close()
					t.Error("a silent exit answered")
				}
			}
		}()
	}
	group.Wait()
}
