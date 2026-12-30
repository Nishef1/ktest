package connectiondns

import "testing"

func answer(last byte, ip [4]byte) []byte {
	msg := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 1, last, 0, 0, 1, 0, 1,
		0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}
	return append(msg, ip[:]...)
}

func TestHijackedRecognisesTheIranianBlockPageOnly(t *testing.T) {
	if !hijacked(answer('x', [4]byte{10, 10, 34, 36})) {
		t.Fatal("block page address not recognised")
	}
	for _, ip := range [][4]byte{{0, 0, 0, 0}, {192, 168, 1, 5}, {142, 250, 1, 1}} {
		if hijacked(answer('x', ip)) {
			t.Fatalf("%v treated as hijacked", ip)
		}
	}
	if hijacked(answer('x', [4]byte{10, 10, 34, 36})[:30]) {
		t.Fatal("truncated answer treated as hijacked")
	}
}
