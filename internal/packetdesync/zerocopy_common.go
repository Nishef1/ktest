package packetdesync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDecoySNI is a whitelisted server name used when constructing
	// short-TTL MSG_ZEROCOPY decoy ClientHello packets.
	DefaultDecoySNI = "chatgpt.com"

	// DefaultDecoyTTL is short enough to reach ISP DPI and expire before the
	// destination server.
	DefaultDecoyTTL = 5

	// DefaultOverwriteDelay gives the NIC/kernel enough time to transmit the
	// decoy before overwriting the pinned zerocopy buffer with the real hello.
	DefaultOverwriteDelay = 12 * time.Millisecond

	// DialModeZeroCopy selects the non-root Decoy222-style MSG_ZEROCOPY strategy.
	DialModeZeroCopy = "zerocopy"
	// DialModeOOB0 selects TCP urgent/OOB byte splitting for IPv6 blacklist firewalls.
	DialModeOOB0 = "oob.0"
	// DialModeFF represents Irancell CDN/Worker F&F shaping profile metadata.
	DialModeFF = "ff"
)

// FFProfile describes the Irancell CDN/Worker F&F shaping parameters.
type FFProfile struct {
	Mask        string
	CipherSuite string
	Fingerprint string
}

// DefaultIrancellFFProfile returns the recommended F&F profile for Irancell CDN/Worker paths.
func DefaultIrancellFFProfile() FFProfile {
	return FFProfile{
		Mask:        "tlshello-0-len",
		CipherSuite: "semi-python",
		Fingerprint: "unsafe",
	}
}

// ErrZeroCopyUnsupported is returned when MSG_ZEROCOPY is unavailable on the
// current OS or kernel version.
var ErrZeroCopyUnsupported = errors.New("MSG_ZEROCOPY SNI spoofing is unsupported on this OS or kernel")

// ErrHelloPartiallySent means some ClientHello bytes already reached the
// socket, so callers must not fall back to writing the whole flight again
// (that would corrupt the TLS stream); the connection should be abandoned
// and another racing path allowed to win.
var ErrHelloPartiallySent = errors.New("ClientHello partially sent")

// ZeroCopyConfig configures the non-root Decoy222-style MSG_ZEROCOPY strategy.
type ZeroCopyConfig struct {
	DecoySNI       string
	DecoyTTL       int
	OverwriteDelay time.Duration
	DialMode       string
	// NetworkKey optionally identifies the active network for AutoTTLCache
	// lookups when DecoyTTL is 0 (auto).
	NetworkKey string
}

// Normalized returns a copy of c with safe defaults applied.
func (c ZeroCopyConfig) Normalized() ZeroCopyConfig {
	if strings.TrimSpace(c.DecoySNI) == "" {
		c.DecoySNI = DefaultDecoySNI
	}
	if c.DecoyTTL < 1 || c.DecoyTTL > 64 {
		c.DecoyTTL = DefaultDecoyTTL
	}
	if c.OverwriteDelay <= 0 {
		c.OverwriteDelay = DefaultOverwriteDelay
	}
	if c.DialMode == "" {
		c.DialMode = DialModeZeroCopy
	}
	return c
}

// ParseKernelVersion extracts major and minor kernel numbers from a
// /proc/sys/kernel/osrelease string (e.g. "5.10.168-android12-9-g1234").
func ParseKernelVersion(osrelease string) (major, minor int, err error) {
	s := strings.TrimSpace(osrelease)
	if s == "" {
		return 0, 0, errors.New("empty kernel version")
	}
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("invalid kernel version %q", s)
	}
	major, err = strconv.Atoi(leadingDigits(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel major %q", parts[0])
	}
	minorDigits := leadingDigits(parts[1])
	if minorDigits == "" {
		return 0, 0, fmt.Errorf("invalid kernel minor %q", parts[1])
	}
	minor, err = strconv.Atoi(minorDigits)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel minor %q", parts[1])
	}
	return major, minor, nil
}

func leadingDigits(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

// KernelSupportsZeroCopy reports whether the given Linux/Android kernel release
// supports non-root SO_ZEROCOPY / MSG_ZEROCOPY reliably (>= 4.19).
func KernelSupportsZeroCopy(osrelease string) bool {
	major, minor, err := ParseKernelVersion(osrelease)
	if err != nil {
		return false
	}
	return major > 4 || (major == 4 && minor >= 19)
}

// BuildDecoyClientHello constructs a valid TLS ClientHello record carrying
// decoySNI with the exact same byte length as real. It uses the TLS padding
// extension (0x0015) and adjusts session_id length if the length remainder is
// 1–3 bytes (smaller than an extension header).
func BuildDecoyClientHello(real []byte, decoySNI string) ([]byte, error) {
	decoySNI = strings.TrimSpace(strings.ToLower(decoySNI))
	if decoySNI == "" || len(decoySNI) > 253 {
		return nil, errors.New("decoy SNI must be a non-empty hostname")
	}
	if len(real) < 47 || real[0] != 0x16 || real[5] != 0x01 {
		return nil, errors.New("input is not a TLS ClientHello record")
	}
	recLen := int(binary.BigEndian.Uint16(real[3:5]))
	if 5+recLen != len(real) {
		return nil, errors.New("TLS record length does not match buffer length")
	}
	// Layout after 5-byte record header + 4-byte handshake header:
	// legacy_version (2) + random (32) + sid_len (1) + sid + suites_len (2) + suites + comp_len (1) + comp
	legacyVer := real[9:11]
	random := real[11:43]
	pos := 43
	if pos+1 > len(real) {
		return nil, errors.New("truncated ClientHello session_id")
	}
	sidLen := int(real[pos])
	pos += 1
	if pos+sidLen > len(real) {
		return nil, errors.New("truncated ClientHello session_id body")
	}
	sid := real[pos : pos+sidLen]
	pos += sidLen
	if pos+2 > len(real) {
		return nil, errors.New("truncated ClientHello cipher_suites")
	}
	suitesLen := int(binary.BigEndian.Uint16(real[pos : pos+2]))
	suites := real[pos+2 : min(len(real), pos+2+suitesLen)]
	pos += 2 + suitesLen
	if pos+1 > len(real) {
		return nil, errors.New("truncated ClientHello compression_methods")
	}
	compLen := int(real[pos])
	comp := real[pos+1 : min(len(real), pos+1+compLen)]

	// Build server_name (0x0000) extension.
	sniExt := buildSNIExtension(decoySNI)
	// Fixed overhead excluding session_id and padding extension:
	// record header (5) + handshake header (4) + version (2) + random (32)
	// + sid_len (1) + suites_len (2) + suites + comp_len (1) + comp + ext_len (2) + sniExt
	baseLen := 5 + 4 + 2 + 32 + 1 + 2 + len(suites) + 1 + len(comp) + 2 + len(sniExt)

	targetLen := len(real)
	// Start with an empty or original session_id (capped at 32) and compute delta.
	sidOut := make([]byte, len(sid))
	copy(sidOut, sid)
	delta := targetLen - (baseLen + len(sidOut))
	if delta < 0 {
		// Shrink session_id down to 0 if needed to make room for decoySNI.
		trim := min(-delta, len(sidOut))
		sidOut = sidOut[:len(sidOut)-trim]
		delta = targetLen - (baseLen + len(sidOut))
	}
	if delta < 0 {
		return nil, fmt.Errorf("decoy SNI %q does not fit in %d-byte ClientHello (short by %d bytes)", decoySNI, targetLen, -delta)
	}

	var padExt []byte
	if delta >= 4 {
		padDataLen := delta - 4
		padExt = make([]byte, 4+padDataLen)
		binary.BigEndian.PutUint16(padExt[0:2], 0x0015) // padding extension
		binary.BigEndian.PutUint16(padExt[2:4], uint16(padDataLen))
	} else if delta > 0 {
		// Remainder is 1-3 bytes: cannot fit a 4-byte padding extension header,
		// so absorb it via session_id length (max 32 bytes) or shrink sid to fit a padding ext.
		if len(sidOut)+delta <= 32 {
			sidOut = append(sidOut, make([]byte, delta)...)
		} else if len(sidOut) >= (4 - delta) {
			shrink := 4 - delta
			sidOut = sidOut[:len(sidOut)-shrink]
			padExt = make([]byte, 4)
			binary.BigEndian.PutUint16(padExt[0:2], 0x0015)
			binary.BigEndian.PutUint16(padExt[2:4], 0)
		} else {
			return nil, fmt.Errorf("cannot match exact length %d with remainder %d", targetLen, delta)
		}
	}

	var exts bytes.Buffer
	exts.Write(sniExt)
	exts.Write(padExt)

	var body bytes.Buffer
	body.Write(legacyVer)
	body.Write(random)
	body.WriteByte(byte(len(sidOut)))
	body.Write(sidOut)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(suites)))
	body.Write(u16[:])
	body.Write(suites)
	body.WriteByte(byte(len(comp)))
	body.Write(comp)
	binary.BigEndian.PutUint16(u16[:], uint16(exts.Len()))
	body.Write(u16[:])
	body.Write(exts.Bytes())

	// Handshake header (type 0x01 + 24-bit length)
	hsLen := body.Len()
	out := make([]byte, 0, 5+4+hsLen)
	out = append(out, 0x16, real[1], real[2], 0, 0)
	binary.BigEndian.PutUint16(out[3:5], uint16(4+hsLen))
	out = append(out, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	out = append(out, body.Bytes()...)

	if len(out) != targetLen {
		return nil, fmt.Errorf("internal length mismatch: got %d want %d", len(out), targetLen)
	}
	return out, nil
}

func buildSNIExtension(host string) []byte {
	nameLen := len(host)
	listLen := 1 + 2 + nameLen
	ext := make([]byte, 4+2+listLen)
	binary.BigEndian.PutUint16(ext[0:2], 0x0000) // server_name
	binary.BigEndian.PutUint16(ext[2:4], uint16(2+listLen))
	binary.BigEndian.PutUint16(ext[4:6], uint16(listLen))
	ext[6] = 0x00 // host_name
	binary.BigEndian.PutUint16(ext[7:9], uint16(nameLen))
	copy(ext[9:], host)
	return ext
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
