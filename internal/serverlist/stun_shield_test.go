package serverlist

import (
	"encoding/base64"
	"testing"
)

func TestUDPServersOpenWithASTUNRequest(t *testing.T) {
	for _, server := range []Server{
		{Protocol: "vless", Network: "kcp"},
		{Protocol: "vless", Network: "xhttp", Security: "tls", ALPN: []string{"h3"}},
		{Protocol: "wireguard", Address: "192.0.2.1"},
	} {
		if kind := server.Shield(); kind != ShieldNoise {
			t.Fatalf("%+v: shield %q", server, kind)
		}
	}
	noises := shieldOutbound(ShieldNoise, TechniqueDefault).Settings.Noises
	if len(noises) != 1 || noises[0].Type != "base64" {
		t.Fatalf("noises %+v", noises)
	}
	packet, err := base64.StdEncoding.DecodeString(noises[0].Packet)
	if err != nil || len(packet) != 20 || packet[1] != 1 || packet[4] != 0x21 || packet[7] != 0x42 {
		t.Fatalf("not a STUN binding request: %x %v", packet, err)
	}
}

func TestAnAmneziaWireGuardFileKeepsItsSettings(t *testing.T) {
	secret, public := base64.StdEncoding.EncodeToString(make([]byte, 32)), base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	file := "[Interface]\nPrivateKey = " + secret + "\nAddress = 10.0.0.2/32\nMTU = 1420\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xc700000001><r 16>\n\n[Peer]\nPublicKey = " + public + "\nEndpoint = 203.0.113.5:443\n"
	link, err := wireGuardFileLink(file)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if s.Amnezia == nil || s.Amnezia.Junk != 4 || s.Amnezia.JunkMax != 70 || len(s.Amnezia.Signature) != 1 {
		t.Fatalf("%+v", s.Amnezia)
	}
	if _, err := s.wireGuard("proxy", "", Options{}); err == nil {
		t.Fatal("AmneziaWG without the relay was accepted")
	}
	s.Address, s.Relayed = "127.0.0.1", true
	out, err := s.wireGuard("proxy", "", Options{})
	if err != nil || out.Settings.MTU != defaultWireGuardMTU {
		t.Fatalf("MTU %d: %v", out.Settings.MTU, err)
	}
}
