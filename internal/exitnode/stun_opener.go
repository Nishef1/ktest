package exitnode

// Clean-room RFC 8489 STUN Binding Request opener and RFC 7983 demux helper,
// written strictly with the Go standard library.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"time"
)

const (
	stunBindingRequest    uint16 = 0x0001
	stunMagicCookie       uint32 = 0x2112A442
	stunHeaderLen                = 20
	stunAttrUsername      uint16 = 0x0006
	stunAttrMessageInteg  uint16 = 0x0008
	stunAttrPriority      uint16 = 0x0024
	stunAttrIceControl    uint16 = 0x802A
	stunAttrSoftware      uint16 = 0x8022
	stunAttrFingerprint   uint16 = 0x8028
	stunFingerprintXOR    uint32 = 0x5354554e
	quicV2Version         uint32 = 0x6b3343cf
	defaultSTUNOpenerIdle        = 25 * time.Second
)

// STUNOpenerConfig configures optional RFC 8489 STUN opener packets sent
// before tunnel datagrams on the same UDP socket.
// Matching field-tested order: STUNCount (default 2) Binding Requests with
// Chrome ICE attributes, optional fake QUIC v2 probe (0x6b3343cf), and
// optional small random junk datagrams.
type STUNOpenerConfig struct {
	Enabled      bool          `json:"enabled"`
	STUNCount    int           `json:"stunCount,omitempty"`
	FakeQUICv2   bool          `json:"fakeQuicV2,omitempty"`
	JunkCount    int           `json:"junkCount,omitempty"`
	ResetSeconds int           `json:"resetSeconds,omitempty"`
	Username     string        `json:"username,omitempty"`
	Reset        time.Duration `json:"-"`
}

func (c STUNOpenerConfig) stunCount() int {
	if c.STUNCount > 0 {
		return min(c.STUNCount, 4)
	}
	return 2 // proven 2x STUN Binding Request sequence for UDP ~15-packet drop
}

func (c STUNOpenerConfig) resetInterval() time.Duration {
	if c.Reset > 0 {
		return c.Reset
	}
	if c.ResetSeconds > 0 {
		return time.Duration(c.ResetSeconds) * time.Second
	}
	return defaultSTUNOpenerIdle
}

// IsSTUNPacket reports whether b is an RFC 8489 STUN message: the leading
// bits 0b00, a full header and the magic cookie. The leading bits alone are not
// enough: every WireGuard message (types 1-4) starts with them too.
func IsSTUNPacket(b []byte) bool {
	return len(b) >= stunHeaderLen && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie
}

// VerifySTUNFingerprint checks the RFC 8489 magic cookie and trailing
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

func appendSTUNAttr(buf []byte, typ uint16, value []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(value)))
	buf = append(buf, hdr[:]...)
	buf = append(buf, value...)
	// RFC 8489 attributes are padded to 4-byte boundaries.
	for len(value)%4 != 0 {
		buf = append(buf, 0)
		value = append(value, 0)
	}
	return buf
}

// BuildSTUNBindingRequest constructs a valid RFC 8489 STUN Binding Request
// with Chrome-style ICE attributes, synthetic MESSAGE-INTEGRITY, and a valid
// CRC32 FINGERPRINT attribute.
func BuildSTUNBindingRequest(username string) ([]byte, error) {
	if username == "" {
		username = "a7f3:9c1e"
	}
	buf := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(buf[0:2], stunBindingRequest)
	binary.BigEndian.PutUint32(buf[4:8], stunMagicCookie)
	if _, err := rand.Read(buf[8:20]); err != nil {
		return nil, err
	}

	buf = appendSTUNAttr(buf, stunAttrUsername, []byte(username))
	var prio [4]byte
	binary.BigEndian.PutUint32(prio[:], 0x6e7f1eff)
	buf = appendSTUNAttr(buf, stunAttrPriority, prio[:])

	var tie [8]byte
	if _, err := rand.Read(tie[:]); err != nil {
		return nil, err
	}
	buf = appendSTUNAttr(buf, stunAttrIceControl, tie[:])
	buf = appendSTUNAttr(buf, stunAttrSoftware, []byte("Chrome/131.0"))

	// MESSAGE-INTEGRITY (HMAC-SHA1) length field must cover through this attribute.
	integrityAttrLen := 24 // 4-byte header + 20-byte HMAC-SHA1
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)-stunHeaderLen+integrityAttrLen))
	mac := hmac.New(sha1.New, []byte("ktest-ice-synthetic-key"))
	mac.Write(buf)
	sum := mac.Sum(nil)
	buf = appendSTUNAttr(buf, stunAttrMessageInteg, sum)

	// FINGERPRINT (CRC32 XOR 0x5354554e) length field must cover through FINGERPRINT.
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)-stunHeaderLen+8))
	fp := crc32.ChecksumIEEE(buf) ^ stunFingerprintXOR
	var fpVal [4]byte
	binary.BigEndian.PutUint32(fpVal[:], fp)
	buf = appendSTUNAttr(buf, stunAttrFingerprint, fpVal[:])
	return buf, nil
}

// BuildFakeQUICv2Probe creates a small long-header packet bearing the RFC 9369
// QUIC v2 version identifier (0x6b3343cf) and random connection ID / payload.
func BuildFakeQUICv2Probe() ([]byte, error) {
	pkt := make([]byte, 64)
	pkt[0] = 0xD0 // long header, fixed bit set (QUIC v2 Initial-like)
	binary.BigEndian.PutUint32(pkt[1:5], quicV2Version)
	pkt[5] = 8 // DCID len
	if _, err := rand.Read(pkt[6:]); err != nil {
		return nil, err
	}
	return pkt, nil
}

// SendSTUNOpener writes STUNCount (default 2) RFC 8489 STUN Binding Requests,
// an optional fake QUIC v2 probe, and optional small junk datagrams to addr
// over the same UDP socket.
func SendSTUNOpener(conn net.PacketConn, addr net.Addr, cfg STUNOpenerConfig) error {
	if conn == nil || addr == nil {
		return errors.New("exitnode: nil conn or addr for STUN opener")
	}
	for i := 0; i < cfg.stunCount(); i++ {
		pkt, err := BuildSTUNBindingRequest(cfg.Username)
		if err != nil {
			return err
		}
		if _, err := conn.WriteTo(pkt, addr); err != nil {
			return err
		}
	}
	if cfg.FakeQUICv2 {
		q, err := BuildFakeQUICv2Probe()
		if err != nil {
			return err
		}
		if _, err := conn.WriteTo(q, addr); err != nil {
			return err
		}
	}
	for i := 0; i < min(cfg.JunkCount, 4); i++ {
		var sz [1]byte
		_, _ = rand.Read(sz[:])
		junk := make([]byte, 32+int(sz[0]%64))
		if _, err := rand.Read(junk); err != nil {
			return err
		}
		// Keep first two bits non-00 so junk isn't misclassified as STUN.
		junk[0] |= 0x80
		if _, err := conn.WriteTo(junk, addr); err != nil {
			return err
		}
	}
	return nil
}
