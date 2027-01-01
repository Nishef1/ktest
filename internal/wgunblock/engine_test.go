package wgunblock

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/wgrelay"
)

func udp(source, target netip.AddrPort, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], source.Addr().AsSlice())
	copy(packet[16:], target.Addr().AsSlice())
	binary.BigEndian.PutUint16(packet[20:], source.Port())
	binary.BigEndian.PutUint16(packet[22:], target.Port())
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(payload)))
	copy(packet[28:], payload)
	checksums(packet, 20)
	return packet
}

func valid(t *testing.T, packet []byte) datagram {
	t.Helper()
	d, ok := parse(packet)
	if !ok || fold(sum(0, packet[:20])) != 0xffff || fold(sum(sum(0, packet[12:20])+17+uint32(len(packet)-20), packet[20:])) != 0xffff {
		t.Fatalf("bad packet %x", packet)
	}
	return d
}

func TestASilentServerGetsANewSourcePortAndRepliesComeHome(t *testing.T) {
	local := netip.MustParseAddrPort("192.0.2.10:51000")
	server := netip.MustParseAddrPort("198.51.100.7:443")
	clock := time.Unix(0, 0)
	engine := NewEngine(nil, nil)
	engine.now = func() time.Time { return clock }
	hello := make([]byte, 148)
	hello[0] = 1
	data := []byte("data")

	other := udp(local, netip.MustParseAddrPort("198.51.100.8:53"), data)
	if out, _ := engine.Outbound(other); len(out) != 1 || string(out[0]) != string(other) {
		t.Fatal("traffic that is not WireGuard changed")
	}
	out, _ := engine.Outbound(udp(local, server, hello))
	if len(out) != 2 || len(valid(t, out[0]).payload) != 20 || valid(t, out[1]).src != local {
		t.Fatalf("the handshake was not opened with STUN: %d packets", len(out))
	}
	for range wgrelay.CutFloor {
		engine.Inbound(udp(server, local, data))
	}
	if engine.rotating[server] {
		t.Fatal("rotation started before anything went silent")
	}
	for range wgrelay.SilentSends + 1 {
		clock = clock.Add(400 * time.Millisecond)
		out, _ = engine.Outbound(udp(local, server, data))
	}
	if !engine.rotating[server] {
		t.Fatal("silence did not start rotation")
	}
	if len(out) != 2 {
		t.Fatal("no new flow was opened")
	}
	moved := valid(t, out[1]).src.Port()
	if moved == local.Port() || valid(t, out[0]).src.Port() != moved {
		t.Fatalf("source port %d", moved)
	}
	back := engine.Inbound(udp(server, netip.AddrPortFrom(local.Addr(), moved), data))
	if got := valid(t, back).dst; got != local {
		t.Fatalf("the reply went to %v", got)
	}
	if learned := engine.Rotating(); len(learned) != 1 || learned[0] != server {
		t.Fatalf("learned %v", learned)
	}
	large := make([]byte, wgrelay.LargePacket+100)
	var hold time.Duration
	for range wgrelay.FlowBudget + 1 {
		if _, hold = engine.Outbound(udp(local, server, large)); hold > 0 {
			break
		}
	}
	if hold != wgrelay.SwitchPause {
		t.Fatalf("an upload switched flows after %v", hold)
	}
}
