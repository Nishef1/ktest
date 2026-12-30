package smartproxy

import (
	"encoding/binary"
	"testing"
)

func TestOnlyAQUICInitialGetsASTUNOpener(t *testing.T) {
	initial := make([]byte, 1200)
	initial[0] = 0xc3
	binary.BigEndian.PutUint32(initial[1:5], 1)
	opener := quicOpener("443", initial)
	if len(opener) != 20 || binary.BigEndian.Uint16(opener) != 1 || binary.BigEndian.Uint32(opener[4:8]) != 0x2112a442 || opener[0]&0xc0 != 0 {
		t.Fatalf("opener = %x", opener)
	}
	handshake := append([]byte(nil), initial...)
	handshake[0] = 0xe3
	version2 := append([]byte(nil), initial...)
	binary.BigEndian.PutUint32(version2[1:5], 0x6b3343cf)
	for name, packet := range map[string][]byte{"short": initial[:100], "handshake": handshake, "version two": version2, "plain": make([]byte, 1200)} {
		if quicOpener("443", packet) != nil {
			t.Fatalf("%s packet got an opener", name)
		}
	}
	if quicOpener("8443", initial) != nil {
		t.Fatal("another port got an opener")
	}
}
