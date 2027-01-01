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
