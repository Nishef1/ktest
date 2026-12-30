package packetdesync

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
)

// syntheticClientHello builds a single-record TLS ClientHello with the given
// session_id length, real SNI, and extra padding-extension bytes so tests can
// hit every length remainder class.
func syntheticClientHello(sidLen int, sni string, pad int) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)              // legacy version
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, byte(sidLen))            // session_id length
	body = append(body, make([]byte, sidLen)...) // session_id
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suites
	body = append(body, 0x01, 0x00)              // compression methods
	var exts []byte
	exts = append(exts, buildSNIExtension(sni)...)
	if pad >= 0 {
		padExt := make([]byte, 4+pad)
		binary.BigEndian.PutUint16(padExt[0:2], 0x0015)
		binary.BigEndian.PutUint16(padExt[2:4], uint16(pad))
		exts = append(exts, padExt...)
	}
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body = append(body, extLen[:]...)
	body = append(body, exts...)

	out := []byte{0x16, 0x03, 0x01, 0, 0, 0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	binary.BigEndian.PutUint16(out[3:5], uint16(4+len(body)))
	return append(out, body...)
}

func TestKernelVersionParsingAndGating(t *testing.T) {
	for _, tc := range []struct {
		release string
		want    bool
	}{
		{"4.18.0", false},
		{"4.19.0", true},
		{"4.19.113-android", true},
		{"5.10.168-android12-9-g1234", true},
		{"6.8.0-31-generic", true},
		{"3.10.0", false},
		{"", false},
		{"garbage", false},
		{"5", false},
	} {
		if got := KernelSupportsZeroCopy(tc.release); got != tc.want {
			t.Errorf("KernelSupportsZeroCopy(%q) = %v, want %v", tc.release, got, tc.want)
		}
	}
	major, minor, err := ParseKernelVersion("5.10.168-android12")
	if err != nil || major != 5 || minor != 10 {
		t.Fatalf("ParseKernelVersion = %d.%d, %v", major, minor, err)
	}
	if _, _, err := ParseKernelVersion("x.y"); err == nil {
		t.Fatal("expected error for non-numeric kernel version")
	}
}

func TestBuildDecoyClientHelloExactLengthAllRemainders(t *testing.T) {
	for _, sidLen := range []int{0, 1, 16, 31, 32} {
		for pad := 0; pad < 16; pad++ {
			real := syntheticClientHello(sidLen, "blocked.example.com", pad)
			for _, decoySNI := range []string{"chatgpt.com", "www.chess.com", "cloudflareinsights.com", "a.co"} {
				decoy, err := BuildDecoyClientHello(real, decoySNI)
				if err != nil {
					t.Fatalf("sid=%d pad=%d decoy=%s: %v", sidLen, pad, decoySNI, err)
				}
				if len(decoy) != len(real) {
					t.Fatalf("sid=%d pad=%d decoy=%s: len %d != real %d", sidLen, pad, decoySNI, len(decoy), len(real))
				}
				if got := int(binary.BigEndian.Uint16(decoy[3:5])); got != len(decoy)-5 {
					t.Fatalf("record length field %d, want %d", got, len(decoy)-5)
				}
				hsLen := int(decoy[6])<<16 | int(decoy[7])<<8 | int(decoy[8])
				if hsLen != len(decoy)-9 {
					t.Fatalf("handshake length field %d, want %d", hsLen, len(decoy)-9)
				}
				if sni, ok := ExtractClientHelloSNI(decoy); !ok || sni != decoySNI {
					t.Fatalf("decoy SNI = %q ok=%v, want %q", sni, ok, decoySNI)
				}
			}
		}
	}
}

func TestBuildDecoyClientHelloErrors(t *testing.T) {
	real := syntheticClientHello(0, "a.co", 0)
	if _, err := BuildDecoyClientHello(real, strings.Repeat("x", 60)+".example.com"); err == nil {
		t.Fatal("expected error when decoy SNI cannot fit")
	}
	if _, err := BuildDecoyClientHello(real, ""); err == nil {
		t.Fatal("expected error for empty decoy SNI")
	}
	if _, err := BuildDecoyClientHello([]byte("GET / HTTP/1.1\r\n\r\n"), "chatgpt.com"); err == nil {
		t.Fatal("expected error for non-TLS input")
	}
	truncated := syntheticClientHello(32, "blocked.example.com", 4)[:60]
	if _, err := BuildDecoyClientHello(truncated, "chatgpt.com"); err == nil {
		t.Fatal("expected error for truncated record")
	}
}

func TestExtractClientHelloSNI(t *testing.T) {
	real := syntheticClientHello(16, "www.youtube.com", 3)
	if sni, ok := ExtractClientHelloSNI(real); !ok || sni != "www.youtube.com" {
		t.Fatalf("SNI = %q ok=%v", sni, ok)
	}
	if _, ok := ExtractClientHelloSNI([]byte{0x16, 0x03}); ok {
		t.Fatal("short input parsed as ClientHello")
	}
}

func TestZeroCopyConfigDefaults(t *testing.T) {
	cfg := ZeroCopyConfig{}.Normalized()
	if cfg.DecoySNI != DefaultDecoySNI || cfg.DecoyTTL != DefaultDecoyTTL ||
		cfg.OverwriteDelay != DefaultOverwriteDelay || cfg.DialMode != DialModeZeroCopy {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	cfg = ZeroCopyConfig{DecoySNI: "www.chess.com", DecoyTTL: 999, OverwriteDelay: time.Millisecond}.Normalized()
	if cfg.DecoyTTL != DefaultDecoyTTL || cfg.DecoySNI != "www.chess.com" {
		t.Fatalf("out-of-range TTL not normalized: %+v", cfg)
	}
	if ZeroCopy != Strategy(DialModeZeroCopy) || OOB0 != Strategy(DialModeOOB0) {
		t.Fatal("strategy constants drifted from dial modes")
	}
}

func TestSendHelpersRejectNilConn(t *testing.T) {
	if err := SendZeroCopyDecoy(nil, syntheticClientHello(0, "a.co", 0), ZeroCopyConfig{}); err == nil {
		t.Fatal("expected error for nil conn")
	}
	if err := SendOOBSplit(nil, []byte{0x16, 0x03}); err == nil {
		t.Fatal("expected error for nil conn")
	}
	if !ZeroCopySupported() {
		// On unsupported OS/kernel the decoy path must report the sentinel so
		// callers can fall back cleanly (nothing was sent).
		if err := SendZeroCopyDecoy(nil, nil, ZeroCopyConfig{}); err == nil {
			t.Fatal("expected unsupported/nil error")
		}
		if OOBSupported() {
			// OOB may still be available on old Linux kernels; only the
			// non-Linux stub pairs both as unsupported.
		}
	}
	if errors.Is(ErrHelloPartiallySent, ErrZeroCopyUnsupported) {
		t.Fatal("partial-send sentinel must be distinct from unsupported")
	}
}

// ExtractClientHelloSNI parses the server_name extension from a single-record
// TLS ClientHello.
func ExtractClientHelloSNI(rec []byte) (string, bool) {
	if len(rec) < 47 || rec[0] != 0x16 || rec[5] != 0x01 {
		return "", false
	}
	end := 5 + int(binary.BigEndian.Uint16(rec[3:5]))
	if end > len(rec) {
		return "", false
	}
	p := 43 // record(5) + hs(4) + ver(2) + random(32)
	skip := func(n int) bool {
		if p+n > end {
			return false
		}
		l := 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(rec[p+i])
		}
		p += n + l
		return p <= end
	}
	if !skip(1) || !skip(2) || !skip(1) || p+2 > end {
		return "", false
	}
	extEnd := p + 2 + int(binary.BigEndian.Uint16(rec[p:p+2]))
	p += 2
	if extEnd > end {
		return "", false
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(rec[p : p+2])
		n := int(binary.BigEndian.Uint16(rec[p+2 : p+4]))
		body := p + 4
		if body+n > extEnd {
			return "", false
		}
		if typ == 0x0000 && n >= 5 {
			nameLen := int(binary.BigEndian.Uint16(rec[body+3 : body+5]))
			if body+5+nameLen <= body+n && nameLen > 0 {
				return string(rec[body+5 : body+5+nameLen]), true
			}
			return "", false
		}
		p = body + n
	}
	return "", false
}
