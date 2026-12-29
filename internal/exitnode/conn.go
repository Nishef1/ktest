package exitnode

import (
	"net"
	"sync"
	"time"
)

// fragmentConn is Xray's finalmask/fragment client conn.
type fragmentConn struct {
	net.Conn
	cfg   Fragment
	count uint64
}

func (c *fragmentConn) lengthFor(seg int) Range {
	if seg >= len(c.cfg.Lengths) {
		seg = len(c.cfg.Lengths) - 1
	}
	return c.cfg.Lengths[seg]
}

func (c *fragmentConn) delayFor(seg int) Range {
	if seg >= len(c.cfg.Delays) {
		seg = len(c.cfg.Delays) - 1
	}
	return c.cfg.Delays[seg]
}

func sleepBetween(r Range) {
	if r.Max > 0 {
		time.Sleep(time.Duration(randBetween(r.Min, r.Max)) * time.Millisecond)
	}
}

func (c *fragmentConn) Write(p []byte) (int, error) {
	c.count++
	if c.cfg.PacketsFrom == 0 && c.cfg.PacketsTo == 1 {
		return c.writeTLSHello(p)
	}
	if c.cfg.PacketsFrom != 0 && (c.count < uint64(c.cfg.PacketsFrom) || c.count > uint64(c.cfg.PacketsTo)) {
		return c.Conn.Write(p)
	}
	maxSplit := randBetween(c.cfg.MaxSplit.Min, c.cfg.MaxSplit.Max)
	var split int64
	for from := 0; ; {
		l := c.lengthFor(int(split))
		to := from + int(randBetween(l.Min, l.Max))
		if to > len(p) || (maxSplit > 0 && split+1 >= maxSplit) {
			to = len(p)
		}
		n, err := c.Conn.Write(p[from:to])
		from += n
		if err != nil {
			return from, err
		}
		sleepBetween(c.delayFor(int(split)))
		split++
		if from >= len(p) {
			return from, nil
		}
	}
}

// writeTLSHello splits the first TLS handshake record into several records.
// With delays exactly ["0"] the records are merged into one write.
func (c *fragmentConn) writeTLSHello(p []byte) (int, error) {
	if c.count != 1 || len(p) <= 5 || p[0] != 22 {
		return c.Conn.Write(p)
	}
	recordLen := 5 + (int(p[3])<<8 | int(p[4]))
	if len(p) < recordLen {
		return c.Conn.Write(p)
	}
	data := p[5:recordLen]
	merge := len(c.cfg.Delays) == 1 && c.cfg.Delays[0].Max == 0
	maxSplit := randBetween(c.cfg.MaxSplit.Min, c.cfg.MaxSplit.Max)
	var hello []byte
	var split int64
	for from := 0; ; {
		l := c.lengthFor(int(split))
		to := from + int(randBetween(l.Min, l.Max))
		if to > len(data) || (maxSplit > 0 && split+1 >= maxSplit) {
			to = len(data)
		}
		n := to - from
		record := make([]byte, 5+n)
		copy(record[:3], p)
		record[3], record[4] = byte(n>>8), byte(n)
		copy(record[5:], data[from:to])
		from = to
		if merge {
			hello = append(hello, record...)
		} else {
			_, err := c.Conn.Write(record)
			sleepBetween(c.delayFor(int(split)))
			if err != nil {
				return 0, err
			}
		}
		split++
		if from == len(data) {
			break
		}
	}
	if len(hello) > 0 {
		if _, err := c.Conn.Write(hello); err != nil {
			return 0, err
		}
	}
	if len(p) > recordLen {
		n, err := c.Conn.Write(p[recordLen:])
		if err != nil {
			return recordLen + n, err
		}
	}
	return len(p), nil
}

// wrapTCP stacks the masks the way Xray does: the first wraps the socket.
func wrapTCP(conn net.Conn, masks []Fragment) net.Conn {
	for _, m := range masks {
		conn = &fragmentConn{Conn: conn, cfg: m}
	}
	return conn
}

// noiseConn is Xray's finalmask/noise client conn: before the first datagram
// to an address, and again once it was idle longer than Reset seconds, it
// sends the configured noise datagrams to that address.
type noiseConn struct {
	net.PacketConn
	cfg  Noise
	mu   sync.Mutex
	next map[string]time.Time
	// res is the shared opt-in UDP resilience state, nil when disabled
	// (the original path, byte for byte). resRecord marks the outermost
	// layer so one datagram feeds the failover tracker exactly once,
	// however many noise layers it crosses.
	res        *resilienceState
	resRecord  bool
	stunOpener STUNOpenerConfig
	stunNext   map[string]time.Time
	fec        *FECEncoder
}

func (c *noiseConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	target := addr
	var bounds SafePayloadBounds
	if c.res != nil {
		target = c.res.targetAddr(addr)
		bounds = c.res.boundsFor(target)
	}
	key := addr.String()
	if c.stunOpener.Enabled && c.resRecord {
		if st := c.stunNext[key]; st.IsZero() || time.Now().After(st) {
			_ = SendSTUNOpener(c.PacketConn, target, c.stunOpener)
			c.stunNext[key] = time.Now().Add(c.stunOpener.resetInterval())
		}
	}
	t := c.next[key]
	if t.IsZero() || (c.cfg.Reset.Max > 0 && time.Now().After(t)) {
		for _, item := range c.cfg.Items {
			noise := item.build()
			if c.res != nil {
				noise = resizeDatagram(noise, bounds)
			}
			_, _ = c.PacketConn.WriteTo(noise, target)
			sleepBetween(item.Delay)
		}
	}
	c.next[key] = time.Now().Add(time.Duration(randBetween(c.cfg.Reset.Min, c.cfg.Reset.Max)) * time.Second)
	payload := p
	if c.res != nil && c.res.cfg.ClampPayload {
		payload = resizeDatagram(p, bounds)
	}
	if c.fec != nil && c.resRecord {
		frames, ferr := c.fec.Encode(payload)
		if ferr != nil {
			return 0, ferr
		}
		var lastErr error
		for _, frame := range frames {
			if _, err := c.PacketConn.WriteTo(frame, target); err != nil {
				lastErr = err
			}
		}
		if c.res != nil {
			c.res.record(addr, lastErr)
		}
		if lastErr != nil {
			return 0, lastErr
		}
		return len(p), nil
	}
	n, err := c.PacketConn.WriteTo(payload, target)
	if c.res != nil && c.resRecord {
		c.res.record(addr, err)
	}
	if err == nil && len(payload) != len(p) {
		// The datagram went out resized (opt-in clamp); the caller
		// handed over len(p) bytes and is told so, as fragmentConn does.
		return len(p), nil
	}
	return n, err
}

func (it NoiseItem) build() []byte {
	if it.Rand.Max <= 0 {
		return it.Packet
	}
	b := make([]byte, randBetween(it.Rand.Min, it.Rand.Max))
	for i := range b {
		b[i] = byte(randBetween(it.RandRange.Min, it.RandRange.Max+1)) // Xray's range is inclusive
	}
	return b
}

// wrapUDP stacks the noise masks over conn, first innermost. With no
// noise masks and resilience disabled it returns conn itself, exactly as
// before; resilience alone still needs a carrier layer to act in.
func wrapUDP(conn net.PacketConn, mask Mask, res *resilienceState) net.PacketConn {
	masks := mask.UDP
	if len(masks) == 0 {
		if res == nil && !mask.STUNOpener.Enabled && !mask.FEC.Enabled {
			return conn
		}
		masks = []Noise{{}}
	}
	var fecEnc *FECEncoder
	if mask.FEC.Enabled {
		fecEnc = NewFECEncoder()
		fecEnc.SetLossRate(mask.FEC.InitialLossRate)
	}
	for i, m := range masks {
		isOuter := i == len(masks)-1
		var enc *FECEncoder
		if isOuter {
			enc = fecEnc
		}
		conn = &noiseConn{PacketConn: conn, cfg: m, next: map[string]time.Time{},
			res: res, resRecord: isOuter,
			stunOpener: mask.STUNOpener, stunNext: map[string]time.Time{},
			fec: enc}
	}
	return conn
}

// WrapTCP gives an outgoing TCP connection this mask's TCP fragments, as the
// exit-node's own dials carry them (used to measure a mask before using it).
func (m Mask) WrapTCP(conn net.Conn) net.Conn { return wrapTCP(conn, m.TCP) }

// WrapUDP gives an outgoing UDP socket this mask's noise bursts and, when
// the mask opts in, its UDP resilience behaviour, with fresh failover and
// probe state for this conn. A disabled opt-in is the original wrap.
func (m Mask) WrapUDP(conn net.PacketConn) (net.PacketConn, error) {
	res, err := newResilienceState(m.Resilience)
	if err != nil {
		return nil, err
	}
	return wrapUDP(conn, m, res), nil
}
