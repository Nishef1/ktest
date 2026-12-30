package packetdesync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAutoTTLTarget is the fallback TLS endpoint probed when calibrating
	// short-TTL MSG_ZEROCOPY decoys.
	DefaultAutoTTLTarget = "1.1.1.1:443"
	// DefaultAutoTTLProbeTimeout bounds a single TTL probe attempt.
	DefaultAutoTTLProbeTimeout = 1500 * time.Millisecond
	// DefaultAutoTTLBudget bounds the entire live TTL calibration pass.
	DefaultAutoTTLBudget = 4 * time.Second
)

// LiveTTLProbeConfig configures a bounded live TTL calibration probe.
type LiveTTLProbeConfig struct {
	Target          string
	RealSNI         string
	DecoySNI        string
	PerProbeTimeout time.Duration
	Budget          time.Duration
}

// Normalized fills defaults for LiveTTLProbeConfig.
func (c LiveTTLProbeConfig) Normalized() LiveTTLProbeConfig {
	if strings.TrimSpace(c.Target) == "" {
		c.Target = DefaultAutoTTLTarget
	}
	if strings.TrimSpace(c.RealSNI) == "" {
		c.RealSNI = DefaultDecoySNI
	}
	if strings.TrimSpace(c.DecoySNI) == "" {
		c.DecoySNI = DefaultDecoySNI
	}
	if c.PerProbeTimeout <= 0 {
		c.PerProbeTimeout = DefaultAutoTTLProbeTimeout
	}
	if c.Budget <= 0 {
		c.Budget = DefaultAutoTTLBudget
	}
	return c
}

// IsGenuineTLSServerHello reports whether b begins with a valid TLS
// ServerHello handshake record (rejecting RST, empty reads, TLS alerts,
// and plaintext HTTP block pages).
func IsGenuineTLSServerHello(b []byte) bool {
	if len(b) < 9 {
		return false
	}
	if b[0] != 0x16 { // handshake record (not alert 0x15 or HTTP 'H')
		return false
	}
	if b[1] != 0x03 || b[2] > 0x04 { // TLS record legacy version 0x0300..0x0304
		return false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen < 4 {
		return false
	}
	if b[5] != 0x02 { // HandshakeType server_hello
		return false
	}
	return true
}

// BuildProbeClientHello constructs a compact, standards-compliant TLS 1.2/1.3
// ClientHello carrying sni so TTL calibration can verify a genuine ServerHello.
func BuildProbeClientHello(sni string) ([]byte, error) {
	sni = strings.TrimSpace(strings.ToLower(sni))
	if sni == "" || len(sni) > 253 {
		return nil, errors.New("packetdesync: probe SNI must be non-empty")
	}
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	var sid [32]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}

	var exts bytes.Buffer
	exts.Write(buildSNIExtension(sni))
	// supported_versions (TLS 1.3 + TLS 1.2)
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03})
	// ec_point_formats (uncompressed)
	exts.Write([]byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00})
	// supported_groups (x25519, secp256r1)
	exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	// signature_algorithms (ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256)
	exts.Write([]byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	body.Write(rnd[:])
	body.WriteByte(byte(len(sid)))
	body.Write(sid[:])
	// Cipher suites (TLS 1.3 + common ECDHE)
	suites := []byte{
		0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
		0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
	}
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(suites)))
	body.Write(u16[:])
	body.Write(suites)
	body.Write([]byte{0x01, 0x00}) // compression: null
	binary.BigEndian.PutUint16(u16[:], uint16(exts.Len()))
	body.Write(u16[:])
	body.Write(exts.Bytes())

	hsLen := body.Len()
	out := make([]byte, 0, 5+4+hsLen)
	out = append(out, 0x16, 0x03, 0x01, 0, 0)
	binary.BigEndian.PutUint16(out[3:5], uint16(4+hsLen))
	out = append(out, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	return append(out, body.Bytes()...), nil
}

// ProbeTTLWithSender executes one bounded TTL probe against cfg.Target using
// dialFn and sendFn, returning true only when a genuine TLS ServerHello arrives.
func ProbeTTLWithSender(
	ctx context.Context,
	cfg LiveTTLProbeConfig,
	ttl int,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	sendFn func(conn net.Conn, realHello []byte, zcfg ZeroCopyConfig) error,
) (bool, error) {
	cfg = cfg.Normalized()
	realHello, err := BuildProbeClientHello(cfg.RealSNI)
	if err != nil {
		return false, err
	}
	pctx, cancel := context.WithTimeout(ctx, cfg.PerProbeTimeout)
	defer cancel()
	if dialFn == nil {
		d := net.Dialer{Timeout: cfg.PerProbeTimeout}
		dialFn = d.DialContext
	}
	conn, err := dialFn(pctx, "tcp", cfg.Target)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if deadline, ok := pctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := sendFn(conn, realHello, ZeroCopyConfig{
		DecoySNI: cfg.DecoySNI,
		DecoyTTL: ttl,
	}); err != nil {
		return false, err
	}
	return readGenuineServerHello(conn), nil
}

func readGenuineServerHello(r io.Reader) bool {
	var buf [64]byte
	n, err := r.Read(buf[:])
	if n == 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return false
	}
	return IsGenuineTLSServerHello(buf[:n])
}

// CalibrateDecoyTTLBounded runs TTL calibration across [MinAutoTTL, MaxAutoTTL]
// using stepped concurrent probes bounded by budget (default <= 4s), returning
// the lowest TTL that succeeds. When no TTL succeeds it falls back to
// DefaultDecoyTTL with Found=false.
func CalibrateDecoyTTLBounded(ctx context.Context, budget time.Duration, probe TTLProbeFunc) (AutoTTLResult, error) {
	if probe == nil {
		return AutoTTLResult{}, errors.New("packetdesync: nil TTL probe func")
	}
	if budget <= 0 {
		budget = DefaultAutoTTLBudget
	}
	bctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// Probe in two small parallel waves (low hops 2..6 first, then 7..10) so
	// common ISP DPI distances converge quickly within <= 3-4s total.
	waves := [][]int{{MinAutoTTL, 3, 4, 5, 6}, {7, 8, 9, MaxAutoTTL}}
	res := AutoTTLResult{
		TTL:          DefaultDecoyTTL,
		Found:        false,
		CalibratedAt: time.Now(),
	}
	for _, wave := range waves {
		if err := bctx.Err(); err != nil {
			return res, err
		}
		outcomes := make([]TTLProbeResult, len(wave))
		var wg sync.WaitGroup
		wg.Add(len(wave))
		for i, ttl := range wave {
			go func(idx, hop int) {
				defer wg.Done()
				ok, err := probe(bctx, hop)
				r := TTLProbeResult{TTL: hop, OK: ok}
				if err != nil {
					r.Error = err.Error()
				}
				outcomes[idx] = r
			}(i, ttl)
		}
		wg.Wait()
		res.Tried = append(res.Tried, outcomes...)
		for _, r := range outcomes {
			if r.OK && r.Error == "" {
				res.TTL = r.TTL
				res.Found = true
				return res, nil
			}
		}
	}
	return res, nil
}
