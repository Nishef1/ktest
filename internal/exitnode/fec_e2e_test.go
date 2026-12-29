package exitnode

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestExitNodeEndToEndSTUNResilienceAndFEC(t *testing.T) {
	maskJSON := `{
		"udp": [{"type": "noise", "settings": {"reset": "30", "noise": [{"rand": "500-500", "delay": "0"}]}}],
		"udpResilience": {
			"enabled": true,
			"dropWindow": [400, 600],
			"maxBelowWindow": 320
		},
		"stunOpener": {"enabled": true, "fakeQuicV2": true, "resetSeconds": 30},
		"fec": {"enabled": true, "initialLossRate": 0.12}
	}`
	mask, err := ParseMask(maskJSON)
	if err != nil {
		t.Fatalf("ParseMask: %v", err)
	}
	if !mask.FEC.Enabled || !mask.STUNOpener.Enabled || !mask.Resilience.Enabled {
		t.Fatalf("expected all three options enabled in parsed mask: %+v", mask)
	}

	// Start exit-node server with FEC enabled so its associate loop decodes FEC frames.
	srv, err := Start(context.Background(), "127.0.0.1:0", mask)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen peer: %v", err)
	}
	defer peer.Close()

	// Wrap peer's outbound socket with the same mask (STUN opener + noise resized out
	// of dropWindow [400,600] to 320 + adaptive XOR-FEC K=4).
	rawClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen rawClient: %v", err)
	}
	defer rawClient.Close()
	wrappedOut, err := mask.WrapUDP(rawClient)
	if err != nil {
		t.Fatalf("WrapUDP: %v", err)
	}

	// 1. Verify 2x STUN opener + QUIC v2 + resized noise (320 bytes, outside [400,600]) + FEC data packet.
	if _, err := wrappedOut.WriteTo([]byte("probe-0"), peer.LocalAddr()); err != nil {
		t.Fatalf("WriteTo probe-0: %v", err)
	}
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	var captured [][]byte
	for i := 0; i < 5; i++ {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
		captured = append(captured, append([]byte(nil), buf[:n]...))
	}
	if !IsSTUNPacket(captured[0]) || !VerifySTUNFingerprint(captured[0]) {
		t.Fatal("packet 0 must be a valid RFC 8489 STUN Binding Request")
	}
	if !IsSTUNPacket(captured[1]) || !VerifySTUNFingerprint(captured[1]) {
		t.Fatal("packet 1 must be the second RFC 8489 STUN Binding Request")
	}
	if binary.BigEndian.Uint32(captured[2][1:5]) != quicV2Version {
		t.Fatal("packet 2 must be a fake QUIC v2 probe")
	}
	if len(captured[3]) != 320 {
		t.Fatalf("expected noise resized out of [400,600] to 320 bytes, got %d", len(captured[3]))
	}
	if captured[4][0] != fecMagic {
		t.Fatalf("expected FEC-framed payload magic 0x%x, got 0x%x", fecMagic, captured[4][0])
	}

	// 2. Connect SOCKS5 UDP ASSOCIATE to server and verify:
	//    - STUN opener from peer is silently ignored
	//    - 1 dropped FEC data packet in a K=4 group is recovered by server's live receive loop
	ctrl, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{5, 1, 0})
	var auth [2]byte
	if _, err := ctrl.Read(auth[:]); err != nil || auth != [2]byte{5, 0} {
		t.Fatalf("socks5 auth failed: %v %v", auth, err)
	}
	_, _ = ctrl.Write([]byte{5, cmdAssociate, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := ctrl.Read(rep[:]); err != nil || rep[1] != 0 {
		t.Fatalf("socks5 associate failed: %v %v", rep, err)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}

	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen localUDP: %v", err)
	}
	defer localUDP.Close()

	// Send one packet through ASSOCIATE to register client addr and learn server UDP socket.
	_, _ = localUDP.WriteToUDP(append(udpHeader(peer.LocalAddr()), []byte("init")...), relayAddr)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	var srvUDP *net.UDPAddr
	for {
		n, from, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("peer read init: %v", err)
		}
		if from != nil {
			srvUDP = from
		}
		if n > 0 && buf[0] == fecMagic {
			break
		}
	}

	// Peer sends STUN opener (silently dropped) + 4 FEC frames (K=4) with packet #1 dropped.
	stun, _ := BuildSTUNBindingRequest("e2e")
	_, _ = peer.WriteToUDP(stun, srvUDP)

	enc := NewFECEncoder()
	enc.SetLossRate(0.12) // K=4
	want := make(map[string]bool)
	for i := 0; i < 4; i++ {
		msg := fmt.Sprintf("e2e-payload-%d", i)
		want[msg] = false
		frames, err := enc.Encode([]byte(msg))
		if err != nil {
			t.Fatalf("Encode %d: %v", i, err)
		}
		for j, frame := range frames {
			if i == 1 && j == 0 {
				continue // simulate 1 lost data packet in transit
			}
			_, _ = peer.WriteToUDP(frame, srvUDP)
		}
	}

	// Verify server delivers all 4 payloads (3 direct + 1 recovered from XOR parity) and no STUN packet.
	_ = localUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	for gotCount := 0; gotCount < 4; {
		n, _, err := localUDP.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("localUDP read %d/4: %v (want=%v)", gotCount, err, want)
		}
		_, payload, err := parseUDP(buf[:n])
		if err != nil {
			t.Fatalf("parseUDP: %v", err)
		}
		if IsSTUNPacket(payload) {
			t.Fatal("STUN packet leaked through server associate loop")
		}
		s := string(bytes.TrimSpace(payload))
		if seen, ok := want[s]; ok && !seen {
			want[s] = true
			gotCount++
		}
	}
	for msg, seen := range want {
		if !seen {
			t.Fatalf("missing payload %q (expected recovery via XOR-FEC)", msg)
		}
	}
}
