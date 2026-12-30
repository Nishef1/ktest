package exitnode

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"net"
	"testing"
	"time"
)

// VerifySTUNFingerprint checks, for these tests, the RFC 8489 magic cookie and trailing
// FINGERPRINT (CRC32 XOR 0x5354554e) attribute on a STUN packet.
func VerifySTUNFingerprint(b []byte) bool {
	if len(b) < stunHeaderLen+8 {
		return false
	}
	if binary.BigEndian.Uint32(b[4:8]) != stunMagicCookie {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	if stunHeaderLen+msgLen != len(b) {
		return false
	}
	fpStart := len(b) - 8
	if binary.BigEndian.Uint16(b[fpStart:fpStart+2]) != stunAttrFingerprint ||
		binary.BigEndian.Uint16(b[fpStart+2:fpStart+4]) != 4 {
		return false
	}
	want := crc32.ChecksumIEEE(b[:fpStart]) ^ stunFingerprintXOR
	got := binary.BigEndian.Uint32(b[fpStart+4 : fpStart+8])
	return got == want
}

func TestBuildAndVerifySTUNBindingRequest(t *testing.T) {
	pkt, err := BuildSTUNBindingRequest("user:pass")
	if err != nil {
		t.Fatalf("BuildSTUNBindingRequest error: %v", err)
	}
	if !IsSTUNPacket(pkt) {
		t.Fatal("STUN packet must match RFC 7983 firstByte&0xC0 == 0x00")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingRequest {
		t.Fatalf("unexpected message type: 0x%x", binary.BigEndian.Uint16(pkt[0:2]))
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		t.Fatalf("unexpected magic cookie: 0x%x", binary.BigEndian.Uint32(pkt[4:8]))
	}
	if !VerifySTUNFingerprint(pkt) {
		t.Fatal("expected valid CRC32 FINGERPRINT")
	}
	// Corrupt one byte and verify fingerprint check rejects it.
	corrupt := append([]byte(nil), pkt...)
	corrupt[10] ^= 0x01
	if VerifySTUNFingerprint(corrupt) {
		t.Fatal("expected corrupted packet to fail fingerprint verification")
	}
	// Non-STUN packet (e.g. QUIC long header) must not match STUN demux.
	q, err := BuildFakeQUICv2Probe()
	if err != nil {
		t.Fatalf("BuildFakeQUICv2Probe error: %v", err)
	}
	if IsSTUNPacket(q) {
		t.Fatal("QUIC v2 probe must not match STUN demux")
	}
	if binary.BigEndian.Uint32(q[1:5]) != quicV2Version {
		t.Fatalf("unexpected QUIC v2 version: 0x%x", binary.BigEndian.Uint32(q[1:5]))
	}
}

func TestSTUNOpenerAndSilentServerDemux(t *testing.T) {
	// Capture packets sent by SendSTUNOpener through wrapUDP.
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen peer: %v", err)
	}
	defer peer.Close()

	raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen raw: %v", err)
	}
	defer raw.Close()

	mask, err := ParseMask(`{"stunOpener": {"enabled": true, "fakeQuicV2": true, "resetSeconds": 30}}`)
	if err != nil {
		t.Fatalf("ParseMask: %v", err)
	}
	wrapped := wrapUDP(raw, mask)

	payload := []byte("hello-tunnel")
	if _, err := wrapped.WriteTo(payload, peer.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	var got [][]byte
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 4; i++ {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
		got = append(got, append([]byte(nil), buf[:n]...))
	}
	if !IsSTUNPacket(got[0]) || !VerifySTUNFingerprint(got[0]) {
		t.Fatalf("packet 0 is not a valid STUN opener")
	}
	if !IsSTUNPacket(got[1]) || !VerifySTUNFingerprint(got[1]) {
		t.Fatalf("packet 1 is not the second valid STUN opener")
	}
	if binary.BigEndian.Uint32(got[2][1:5]) != quicV2Version {
		t.Fatalf("packet 2 is not a fake QUIC v2 probe")
	}
	if !bytes.Equal(got[3], payload) {
		t.Fatalf("packet 3 payload mismatch: got %q want %q", got[3], payload)
	}

	// Verify Server.associate silently ignores STUN datagrams from remote peer.
	srv, err := Start(context.Background(), "127.0.0.1:0", Mask{})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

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
		t.Fatalf("listen local udp: %v", err)
	}
	defer localUDP.Close()

	// Send one real payload to register client addr with associate.
	pkt := append(udpHeader(peer.LocalAddr()), []byte("ping")...)
	_, _ = localUDP.WriteToUDP(pkt, relayAddr)

	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, fromSrv, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer read from server: %v", err)
	}

	// Only real STUN is demultiplexed away. A WireGuard handshake response
	// also starts with two zero bits and must reach the client.
	stun, _ := BuildSTUNBindingRequest("test")
	wireguard := make([]byte, 92)
	wireguard[0] = 2
	for i := 4; i < len(wireguard); i++ {
		wireguard[i] = byte(i)
	}
	for _, reply := range [][]byte{stun, wireguard, []byte("real-reply")} {
		_, _ = peer.WriteToUDP(reply, fromSrv)
	}

	_ = localUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, want := range [][]byte{wireguard, []byte("real-reply")} {
		n, _, err := localUDP.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("localUDP read: %v", err)
		}
		if !bytes.HasSuffix(buf[:n], want) {
			t.Fatalf("expected %q to be delivered, got %q", want, buf[:n])
		}
	}
}

func TestPresetUDPSTUNEmitsSequenceWithoutNoiseFlood(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen peer: %v", err)
	}
	defer peer.Close()
	raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen raw: %v", err)
	}
	defer raw.Close()

	mask, err := Preset(PresetUDPSTUN)
	if err != nil {
		t.Fatalf("Preset(%s): %v", PresetUDPSTUN, err)
	}
	wrapped := wrapUDP(raw, mask)
	payload := []byte("quic-initial")
	if _, err := wrapped.WriteTo(payload, peer.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	var got [][]byte
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 6; i++ {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
		got = append(got, append([]byte(nil), buf[:n]...))
	}
	if !IsSTUNPacket(got[0]) || !VerifySTUNFingerprint(got[0]) ||
		!IsSTUNPacket(got[1]) || !VerifySTUNFingerprint(got[1]) {
		t.Fatalf("first two packets must be valid STUN Binding Requests")
	}
	if binary.BigEndian.Uint32(got[2][1:5]) != quicV2Version {
		t.Fatalf("packet 2 must be fake QUIC v2 probe")
	}
	for i := 3; i <= 4; i++ {
		if len(got[i]) < 32 || len(got[i]) >= 96 || IsSTUNPacket(got[i]) {
			t.Fatalf("junk packet %d unexpected: len=%d first=0x%02x", i, len(got[i]), got[i][0])
		}
	}
	if !bytes.Equal(got[5], payload) {
		t.Fatalf("packet 5 payload mismatch: got %q want %q", got[5], payload)
	}
}
