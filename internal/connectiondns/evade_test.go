package connectiondns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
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
	lookup := evasiveLookup(evasiveExchange(chosenEvasions(filteringResolver(t))), dnsTypeA)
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

func nameAt(message []byte, offset int) string {
	var labels []string
	for hops := 0; hops < 4 && offset < len(message) && message[offset] != 0; {
		if message[offset]&0xC0 == 0xC0 {
			offset, hops = int(message[offset+1]), hops+1
			continue
		}
		n := int(message[offset])
		labels = append(labels, string(message[offset+1:offset+1+n]))
		offset += 1 + n
	}
	return strings.Join(labels, ".")
}

func TestDisguisedQueriesStillAskForTheSameName(t *testing.T) {
	query, err := buildQuery("www.blocked.example", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	query[11] = 1
	query = append(query, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0)
	end, err := wireQuestionEnd(query)
	if err != nil {
		t.Fatal(err)
	}
	original := slices.Clone(query)
	moved := withForwardName(query, end)
	if nameAt(moved, dnsHeaderLength) != "www.blocked.example" || moved[dnsHeaderLength]&0xC0 != 0xC0 {
		t.Fatalf("moved name: %x", moved)
	}
	if len(moved) != end+2 || moved[11] != 0 || binary.BigEndian.Uint16(moved[14:16]) != dnsTypeA {
		t.Fatalf("moved query: %x", moved)
	}
	claimed := withClaimedAnswer(query, end)
	if len(claimed) != end || claimed[7] != 1 || claimed[11] != 0 {
		t.Fatalf("claimed query: %x", claimed)
	}
	if marked := withReservedBit(query, end); marked[3]&reservedBit == 0 {
		t.Fatalf("marked query: %x", marked)
	}
	if !bytes.Equal(query, original) {
		t.Fatal("the caller's query was changed")
	}
}
