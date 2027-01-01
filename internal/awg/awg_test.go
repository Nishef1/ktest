package awg

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

func signed(message []byte, public []byte) bool {
	key := blake2s.Sum256(append([]byte("mac1----"), public...))
	mac, _ := blake2s.New128(key[:])
	at := len(message) - 32
	_, _ = mac.Write(message[:at])
	return bytes.Equal(mac.Sum(nil), message[at:at+16])
}

func TestStandardPacketsBecomeAmneziaOnesAndBack(t *testing.T) {
	settings := map[string]string{"jc": "3", "jmin": "40", "jmax": "70", "s1": "15", "s2": "20", "s4": "8",
		"h1": "100-200", "h2": "300", "h3": "400", "h4": "500-600", "i1": "<b0xc7000001><r 8><rc 4><rd 3><t>"}
	params, err := Parse(func(key string) string { return settings[key] })
	if err != nil || params == nil {
		t.Fatal(params, err)
	}
	private := bytes.Repeat([]byte{7}, 32)
	public, _ := curve25519.X25519(private, curve25519.Basepoint)
	server := bytes.Repeat([]byte{9}, 32)
	codec, err := NewCodec(*params, base64.StdEncoding.EncodeToString(server), base64.StdEncoding.EncodeToString(private))
	if err != nil {
		t.Fatal(err)
	}
	preamble := codec.Preamble()
	if len(preamble) != 4 || len(preamble[0]) != 4+8+4+3+4 || preamble[0][0] != 0xc7 || len(preamble[1]) < 40 || len(preamble[1]) > 70 {
		t.Fatalf("preamble %d packets, first %x", len(preamble), preamble[0])
	}
	initiation := make([]byte, initiationSize)
	initiation[0] = 1
	sent := codec.Outbound(initiation)
	body := sent[15:]
	if header := binary.LittleEndian.Uint32(body); len(sent) != 163 || header < 100 || header > 200 || !signed(body, server) {
		t.Fatalf("initiation %d bytes", len(sent))
	}
	response := make([]byte, responseSize)
	binary.LittleEndian.PutUint32(response, 300)
	back, ok := codec.Inbound(append(random(20), response...))
	if !ok || len(back) != responseSize || back[0] != 2 || !signed(back, public) {
		t.Fatal("the response did not come back as WireGuard")
	}
	data := make([]byte, 48)
	data[0] = 4
	data[20] = 1
	out := codec.Outbound(data)
	echoed, ok := codec.Inbound(out)
	if !ok || !bytes.Equal(echoed, data) || len(out) != 56 {
		t.Fatalf("data did not survive: %x", echoed)
	}
	if _, ok := codec.Inbound(random(90)); ok {
		t.Fatal("junk was accepted")
	}
}

func TestPlainSettingsNeedNoCodec(t *testing.T) {
	for _, settings := range []map[string]string{{}, {"jc": "0", "s1": "0", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}} {
		if params, err := Parse(func(key string) string { return settings[key] }); err != nil || params != nil {
			t.Fatal(settings, params, err)
		}
	}
	for _, settings := range []map[string]string{{"h1": "5", "h2": "5"}, {"jc": "x"}, {"jmin": "50", "jmax": "10"}, {"i1": "<zz 3>"}} {
		if _, err := Parse(func(key string) string { return settings[key] }); err == nil {
			t.Fatal("accepted", settings)
		}
	}
}
