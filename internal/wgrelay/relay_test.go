package wgrelay

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestTheRelayOpensAndRotatesItsFlows(t *testing.T) {
	for _, mode := range []struct {
		stun, rotate bool
		flows        int
	}{{true, false, 1}, {true, true, 6}, {false, false, 1}} {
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
					if mode.stun {
						continue
					}
				}
				_, _ = server.WriteToUDPAddrPort(packet[:n], from)
			}
		}()
		relay, err := Start(server.LocalAddr().(*net.UDPAddr).AddrPort(), mode.stun, mode.rotate)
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
		for i := range 3 * flowBudget {
			want := fmt.Sprintf("packet %d", i)
			if _, err := client.Write([]byte(want)); err != nil {
				t.Fatal(err)
			}
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := client.Read(reply)
			if err != nil || string(reply[:n]) != want {
				t.Fatalf("%+v: %q came back as %q: %v", mode, want, reply[:n], err)
			}
		}
		if flows := len(first); flows != mode.flows {
			t.Fatalf("%+v: %d flows", mode, flows)
		}
		packet := <-first
		if opened := len(packet) == 20 && packet[1] == 1 && packet[4] == 0x21 && packet[7] == 0x42; opened != mode.stun {
			t.Fatalf("%+v: a flow opened with %x", mode, packet)
		}
	}
}
