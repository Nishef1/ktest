package wgunblock

import (
	"crypto/rand"
	"encoding/binary"
	"maps"
	mrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/wgrelay"
)

const (
	keptPorts = 64
	firstPort = 20000
	portCount = 40000
)

var warpRanges = []netip.Prefix{
	netip.MustParsePrefix("162.159.192.0/22"),
	netip.MustParsePrefix("188.114.96.0/20"),
}

type session struct {
	local, mapped  uint16
	sent, received int
	bytes, total   int
	silent         int
	since          time.Time
}

type Engine struct {
	mu       sync.Mutex
	rotating map[netip.AddrPort]bool
	sessions map[netip.AddrPort]map[uint16]*session
	mapped   map[netip.AddrPort]map[uint16]uint16
	order    map[netip.AddrPort][]uint16
	note     func(string)
	persist  func([]netip.AddrPort)
	now      func() time.Time
}

func NewEngine(rotating []netip.AddrPort, note func(string)) *Engine {
	if note == nil {
		note = func(string) {}
	}
	known := map[netip.AddrPort]bool{}
	for _, peer := range rotating {
		known[peer] = true
	}
	return &Engine{
		rotating: known, sessions: map[netip.AddrPort]map[uint16]*session{},
		mapped: map[netip.AddrPort]map[uint16]uint16{}, order: map[netip.AddrPort][]uint16{},
		note: note, persist: func([]netip.AddrPort) {}, now: time.Now,
	}
}

type datagram struct {
	header   int
	src, dst netip.AddrPort
	payload  []byte
}

func parse(packet []byte) (datagram, bool) {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return datagram{}, false
	}
	header := int(packet[0]&0x0f) * 4
	if header < 20 || len(packet) < header+8 || binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
		return datagram{}, false
	}
	source, _ := netip.AddrFromSlice(packet[12:16])
	target, _ := netip.AddrFromSlice(packet[16:20])
	return datagram{
		header:  header,
		src:     netip.AddrPortFrom(source, binary.BigEndian.Uint16(packet[header:])),
		dst:     netip.AddrPortFrom(target, binary.BigEndian.Uint16(packet[header+2:])),
		payload: packet[header+8:],
	}, true
}

func Initiation(payload []byte) bool {
	return len(payload) == 148 && payload[0] == 1 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0
}

func (e *Engine) Outbound(packet []byte) ([][]byte, time.Duration) {
	d, ok := parse(packet)
	if !ok {
		return [][]byte{packet}, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	peer := d.dst
	sessions := e.sessions[peer]
	if sessions == nil {
		if !Initiation(d.payload) {
			return [][]byte{packet}, 0
		}
		sessions = map[uint16]*session{}
		e.sessions[peer], e.mapped[peer] = sessions, map[uint16]uint16{}
		e.note("WireGuard to " + peer.String())
	}
	now, hold := e.now(), time.Duration(0)
	s, opening := sessions[d.src.Port()], false
	if s == nil {
		s = &session{local: d.src.Port(), mapped: d.src.Port()}
		sessions[s.local], opening = s, true
		e.remember(peer, s.mapped, s.local)
	}
	warp := slices.ContainsFunc(warpRanges, func(p netip.Prefix) bool { return p.Contains(peer.Addr()) })
	found := !warp && e.watch(peer, s, now)
	if e.rotating[peer] && (found || s.sent+s.received >= wgrelay.FlowBudget) {
		if s.sent > 0 && s.bytes/s.sent > wgrelay.LargePacket {
			hold = wgrelay.SwitchPause
		}
		s.mapped, s.sent, s.received, s.bytes, opening = e.freePort(peer), 0, 0, 0, true
		e.remember(peer, s.mapped, s.local)
	}
	if s.total == 0 && Initiation(d.payload) {
		opening = true
	}
	s.sent++
	s.bytes += len(d.payload)
	out := [][]byte{}
	if opening {
		out = append(out, stunPacket(packet[:d.header], s.mapped, peer.Port()))
	}
	return append(out, rewrite(packet, d.header, s.mapped, peer.Port())), hold
}

func (e *Engine) watch(peer netip.AddrPort, s *session, now time.Time) bool {
	if e.rotating[peer] || s.total == 0 || s.sent+s.received < wgrelay.CutFloor {
		return false
	}
	if s.silent == 0 || now.Sub(s.since) >= wgrelay.SilentWindow {
		s.silent, s.since = 0, now
	}
	s.silent++
	if s.silent <= wgrelay.SilentSends || now.Sub(s.since) < wgrelay.SilentAfter {
		return false
	}
	e.rotating[peer] = true
	e.note(peer.String() + " went silent after it answered; moving the source port from now on")
	e.persist(slices.SortedFunc(maps.Keys(e.rotating), netip.AddrPort.Compare))
	return true
}

func (e *Engine) Rotating() []netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.SortedFunc(maps.Keys(e.rotating), netip.AddrPort.Compare)
}

func (e *Engine) remember(peer netip.AddrPort, mapped, local uint16) {
	e.mapped[peer][mapped] = local
	e.order[peer] = append(e.order[peer], mapped)
	if len(e.order[peer]) > keptPorts {
		delete(e.mapped[peer], e.order[peer][0])
		e.order[peer] = e.order[peer][1:]
	}
}

func (e *Engine) freePort(peer netip.AddrPort) uint16 {
	for {
		port := uint16(firstPort + mrand.IntN(portCount))
		if _, used := e.mapped[peer][port]; !used {
			return port
		}
	}
}

func (e *Engine) Inbound(packet []byte) []byte {
	d, ok := parse(packet)
	if !ok {
		return packet
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	local, known := e.mapped[d.src][d.dst.Port()]
	if !known {
		return packet
	}
	if s := e.sessions[d.src][local]; s != nil {
		s.received++
		s.total++
		s.silent = 0
	}
	if local == d.dst.Port() {
		return packet
	}
	return rewrite(packet, d.header, d.src.Port(), local)
}

func rewrite(packet []byte, header int, source, target uint16) []byte {
	out := slices.Clone(packet)
	binary.BigEndian.PutUint16(out[header:], source)
	binary.BigEndian.PutUint16(out[header+2:], target)
	checksums(out, header)
	return out
}

func stunPacket(ipHeader []byte, source, target uint16) []byte {
	payload := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	_, _ = rand.Read(payload[8:])
	header := len(ipHeader)
	out := make([]byte, header+8+len(payload))
	copy(out, ipHeader)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	binary.BigEndian.PutUint16(out[header:], source)
	binary.BigEndian.PutUint16(out[header+2:], target)
	binary.BigEndian.PutUint16(out[header+4:], uint16(8+len(payload)))
	copy(out[header+8:], payload)
	checksums(out, header)
	return out
}

func checksums(packet []byte, header int) {
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:], ^fold(sum(0, packet[:header])))
	udp := packet[header:]
	udp[6], udp[7] = 0, 0
	total := sum(0, packet[12:20])
	total += 17 + uint32(len(udp))
	value := ^fold(sum(total, udp))
	if value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], value)
}

func sum(total uint32, data []byte) uint32 {
	for i := 0; i+1 < len(data); i += 2 {
		total += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		total += uint32(data[len(data)-1]) << 8
	}
	return total
}

func fold(total uint32) uint16 {
	for total>>16 != 0 {
		total = total&0xffff + total>>16
	}
	return uint16(total)
}
