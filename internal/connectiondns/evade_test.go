package connectiondns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func filteringResolver(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buffer := make([]byte, 512)
		for {
			n, peer, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			address := []byte{10, 10, 34, 36}
			if buffer[3]&reservedBit != 0 {
				address = []byte{93, 184, 215, 14}
			}
			end, err := wireQuestionEnd(buffer[:n])
			if err != nil {
				continue
			}
			response := append([]byte(nil), buffer[:end]...)
			response[2], response[3], response[7], response[11] = 0x81, 0x80, 1, 0
			response = append(response, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			_, _ = conn.WriteToUDP(append(response, address...), peer)
		}
	}()
	return conn.LocalAddr().String()
}

func TestEvasiveLookupGetsPastTheHijack(t *testing.T) {
	lookup := evasiveLookup(evasiveExchange([]string{filteringResolver(t)}), dnsTypeA)
	addresses, err := lookup(context.Background(), "blocked.example")
	if err != nil || len(addresses) != 1 || addresses[0] != "93.184.215.14" {
		t.Fatalf("addresses=%v err=%v", addresses, err)
	}
}

func TestChosenDNSServerIsAskedPastTheHijack(t *testing.T) {
	server := filteringResolver(t)
	exchange, err := NewCustomWireDNS(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	query, err := buildQuery("blocked.example", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	response, err := exchange(context.Background(), query)
	if err != nil || hijacked(response) || response[3]&reservedBit != 0 {
		t.Fatalf("response=%x err=%v", response, err)
	}
	resolver, err := resolverForServer(server, "udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := resolver.LookupIP(context.Background(), "ip4", "blocked.example")
	if err != nil || ips[0].String() != "93.184.215.14" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
}

func TestTheBackupAnswersWhenEncryptedDNSIsBlocked(t *testing.T) {
	blocked := func(context.Context, string) ([]string, error) { return nil, errors.New("reset") }
	backup := func(context.Context, string) ([]string, error) { return []string{"93.184.215.14"}, nil }
	addresses, err := hedged(blocked, backup, time.Hour)(context.Background(), "blocked.example")
	if err != nil || len(addresses) != 1 {
		t.Fatalf("addresses=%v err=%v", addresses, err)
	}
	if _, err := hedged(blocked, blocked, time.Millisecond)(context.Background(), "blocked.example"); err == nil {
		t.Fatal("two failures reported success")
	}
}
