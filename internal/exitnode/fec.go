package exitnode

// Clean-room adaptive block XOR parity FEC for lossy UDP links.
// Zero third-party dependencies: Go stdlib only.
//
// Overhead policy:
//   - rolling loss < 2%  : 0% overhead (K=0, parity disabled)
//   - rolling loss 2-8%  : 1 parity per K=8 data packets (~12.5% overhead)
//   - rolling loss > 8%  : 1 parity per K=4 data packets (~25% overhead)

import (
	"encoding/binary"
	"errors"
	"sync"
)

const (
	fecMagic      byte = 0xF7
	fecKindData   byte = 1
	fecKindParity byte = 2
	fecHeaderLen       = 10 // magic(1) + kind(1) + groupID(4) + index(1) + groupSize(1) + origLen(2)
	fecWindowSize      = 64
)

// AdaptiveFECGroupSize chooses the XOR parity block size K for the given
// rolling loss ratio in [0, 1]. Zero disables parity emission (0% overhead).
func AdaptiveFECGroupSize(lossRate float64) int {
	switch {
	case lossRate < 0.02:
		return 0
	case lossRate <= 0.08:
		return 8
	default:
		return 4
	}
}

// LossTracker maintains a bounded rolling window of packet delivery outcomes.
type LossTracker struct {
	mu     sync.Mutex
	window [fecWindowSize]bool // true = lost
	pos    int
	count  int
}

// Record logs one packet outcome (lost=true when missing).
func (t *LossTracker) Record(lost bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.window[t.pos] = lost
	t.pos = (t.pos + 1) % fecWindowSize
	if t.count < fecWindowSize {
		t.count++
	}
}

// LossRate returns the rolling fraction of lost packets in [0, 1].
func (t *LossTracker) LossRate() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.count == 0 {
		return 0
	}
	lost := 0
	for i := 0; i < t.count; i++ {
		if t.window[i] {
			lost++
		}
	}
	return float64(lost) / float64(t.count)
}

// FECEncoder wraps data payloads and adaptively appends one XOR parity packet
// per K data packets when rolling packet loss warrants it.
type FECEncoder struct {
	mu        sync.Mutex
	lossRate  float64
	groupID   uint32
	groupSize int
	index     int
	parity    []byte
	maxLen    int
}

// NewFECEncoder creates an adaptive XOR-FEC encoder starting with 0% overhead.
func NewFECEncoder() *FECEncoder { return &FECEncoder{} }

// SetLossRate updates the observed rolling packet loss rate in [0, 1].
// It takes effect cleanly at the next block boundary (or immediately if idle).
func (e *FECEncoder) SetLossRate(rate float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	e.lossRate = rate
	if e.index == 0 {
		e.groupSize = AdaptiveFECGroupSize(rate)
	}
}

// GroupSize returns the currently active parity block size K (0 = disabled).
func (e *FECEncoder) GroupSize() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.groupSize
}

// Encode frames payload as an FEC data packet and, when the K-th packet in an
// active group completes, also returns the group's XOR parity packet.
func (e *FECEncoder) Encode(payload []byte) ([][]byte, error) {
	if len(payload) > 65535 {
		return nil, errors.New("exitnode: FEC payload exceeds uint16 length")
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.index == 0 {
		e.groupSize = AdaptiveFECGroupSize(e.lossRate)
		e.groupID++
		e.parity = nil
		e.maxLen = 0
	}

	k := e.groupSize
	dataPkt := make([]byte, fecHeaderLen+len(payload))
	dataPkt[0] = fecMagic
	dataPkt[1] = fecKindData
	binary.BigEndian.PutUint32(dataPkt[2:6], e.groupID)
	dataPkt[6] = byte(e.index)
	dataPkt[7] = byte(k)
	binary.BigEndian.PutUint16(dataPkt[8:10], uint16(len(payload)))
	copy(dataPkt[fecHeaderLen:], payload)

	// When loss < 2% (k == 0), emit data packet only with zero parity overhead.
	if k == 0 {
		return [][]byte{dataPkt}, nil
	}

	// Accumulate length-prefixed XOR into parity (2-byte origLen + payload).
	need := 2 + len(payload)
	if need > len(e.parity) {
		grown := make([]byte, need)
		copy(grown, e.parity)
		e.parity = grown
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	e.parity[0] ^= lenBuf[0]
	e.parity[1] ^= lenBuf[1]
	for i, b := range payload {
		e.parity[2+i] ^= b
	}
	if need > e.maxLen {
		e.maxLen = need
	}
	e.index++
	if e.index < k {
		return [][]byte{dataPkt}, nil
	}

	parityPkt := make([]byte, fecHeaderLen+e.maxLen)
	parityPkt[0] = fecMagic
	parityPkt[1] = fecKindParity
	binary.BigEndian.PutUint32(parityPkt[2:6], e.groupID)
	parityPkt[6] = byte(k)
	parityPkt[7] = byte(k)
	binary.BigEndian.PutUint16(parityPkt[8:10], uint16(e.maxLen))
	copy(parityPkt[fecHeaderLen:], e.parity[:e.maxLen])

	e.index = 0
	e.parity = nil
	e.maxLen = 0
	return [][]byte{dataPkt, parityPkt}, nil
}

type fecGroup struct {
	size      int
	received  map[int][]byte
	parity    []byte
	recovered bool
}

// FECDecoder reconstructs single lost data packets per XOR block without
// waiting for an RTT retransmission.
type FECDecoder struct {
	mu     sync.Mutex
	groups map[uint32]*fecGroup
	order  []uint32
}

// NewFECDecoder creates a stateful XOR-FEC decoder.
func NewFECDecoder() *FECDecoder {
	return &FECDecoder{groups: make(map[uint32]*fecGroup)}
}

// Receive processes one framed FEC packet and returns any decoded data payloads
// (including a recovered missing packet when a group has K-1 data + 1 parity).
func (d *FECDecoder) Receive(pkt []byte) (payloads [][]byte, recovered bool, err error) {
	if len(pkt) < fecHeaderLen || pkt[0] != fecMagic {
		return nil, false, errors.New("exitnode: not an FEC packet")
	}
	kind := pkt[1]
	groupID := binary.BigEndian.Uint32(pkt[2:6])
	index := int(pkt[6])
	groupSize := int(pkt[7])
	origLen := int(binary.BigEndian.Uint16(pkt[8:10]))
	body := pkt[fecHeaderLen:]
	if len(body) != origLen {
		return nil, false, errors.New("exitnode: FEC length mismatch")
	}

	// Unprotected data packet (0% overhead mode).
	if kind == fecKindData && groupSize == 0 {
		out := make([]byte, len(body))
		copy(out, body)
		return [][]byte{out}, false, nil
	}
	if groupSize <= 0 {
		return nil, false, errors.New("exitnode: invalid FEC group size")
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.groups[groupID]
	if !ok {
		g = &fecGroup{size: groupSize, received: make(map[int][]byte)}
		d.groups[groupID] = g
		d.order = append(d.order, groupID)
		for len(d.order) > 64 {
			old := d.order[0]
			d.order = d.order[1:]
			delete(d.groups, old)
		}
	}

	switch kind {
	case fecKindData:
		if index >= groupSize {
			return nil, false, errors.New("exitnode: FEC data index out of range")
		}
		if _, dup := g.received[index]; !dup {
			cp := make([]byte, len(body))
			copy(cp, body)
			g.received[index] = cp
			payloads = append(payloads, cp)
		}
	case fecKindParity:
		cp := make([]byte, len(body))
		copy(cp, body)
		g.parity = cp
	default:
		return nil, false, errors.New("exitnode: unknown FEC packet kind")
	}

	if !g.recovered && g.parity != nil && len(g.received) == g.size-1 {
		xor := make([]byte, len(g.parity))
		copy(xor, g.parity)
		for _, data := range g.received {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
			xor[0] ^= lenBuf[0]
			xor[1] ^= lenBuf[1]
			for i, b := range data {
				if 2+i < len(xor) {
					xor[2+i] ^= b
				}
			}
		}
		if len(xor) >= 2 {
			recLen := int(binary.BigEndian.Uint16(xor[0:2]))
			if 2+recLen <= len(xor) {
				rec := make([]byte, recLen)
				copy(rec, xor[2:2+recLen])
				g.recovered = true
				payloads = append(payloads, rec)
				recovered = true
			}
		}
	}
	return payloads, recovered, nil
}
