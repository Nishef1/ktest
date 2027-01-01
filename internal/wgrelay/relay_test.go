package wgrelay

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEveryNewSourcePortStartsWithASTUNRequest(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	first := make(chan []byte, 100)
	go func() {
		seen := map[netip.AddrPort]bool{}
		packet := make([]byte, 2048)
		for {
			n, from, err := server.ReadFromUDPAddrPort(packet)
			if err != nil {
				return
			}
			if !seen[from] {
				seen[from] = true
				first <- append([]byte(nil), packet[:n]...)
				continue
			}
			_, _ = server.WriteToUDPAddrPort(packet[:n], from)
		}
	}()
	relay, err := Start(server.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relay.Port()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	reply := make([]byte, 2048)
	exchange := func(count int) {
		for i := range count {
			want := fmt.Sprintf("packet %d", i)
			if _, err := client.Write([]byte(want)); err != nil {
				t.Fatal(err)
			}
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := client.Read(reply)
			if err != nil || string(reply[:n]) != want {
				t.Fatalf("%q came back as %q: %v", want, reply[:n], err)
			}
		}
	}
	exchange(3 * flowBudget)
	if len(first) != 1 {
		t.Fatalf("%d flows before rotating", len(first))
	}
	relay.Rotate()
	exchange(3 * flowBudget)
	if flows := len(first); flows != 7 {
		t.Fatalf("%d flows after rotating", flows)
	}
	for range len(first) {
		packet := <-first
		if len(packet) != 20 || packet[1] != 1 || packet[4] != 0x21 || packet[7] != 0x42 {
			t.Fatalf("a flow opened with %x", packet)
		}
	}
}
