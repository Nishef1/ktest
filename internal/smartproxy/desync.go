package smartproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/packetdesync"
)

func sniRange(f []byte) (start, end int, ok bool) {
	if len(f) < 9 || f[0] != 0x16 || f[5] != 0x01 {
		return 0, 0, false
	}
	recEnd := 5 + int(binary.BigEndian.Uint16(f[3:5]))
	if recEnd > len(f) {
		return 0, 0, false
	}
	p := 5 + 4 + 2 + 32
	skip := func(lenBytes int) bool {
		if p+lenBytes > recEnd {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(f[p+i])
		}
		p += lenBytes + n
		return p <= recEnd
	}
	if !skip(1) || !skip(2) || !skip(1) {
		return 0, 0, false
	}
	if p+2 > recEnd {
		return 0, 0, false
	}
	extEnd := p + 2 + int(binary.BigEndian.Uint16(f[p:p+2]))
	p += 2
	if extEnd > recEnd {
		return 0, 0, false
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(f[p : p+2])
		n := int(binary.BigEndian.Uint16(f[p+2 : p+4]))
		body := p + 4
		if body+n > extEnd {
			return 0, 0, false
		}
		if typ == 0 && n >= 5 {
			nameLen := int(binary.BigEndian.Uint16(f[body+3 : body+5]))
			if body+5+nameLen <= body+n && nameLen > 0 {
				return body + 5, body + 5 + nameLen, true
			}
			return 0, 0, false
		}
		p = body + n
	}
	return 0, 0, false
}

func splitRecords(f []byte, cuts []int) ([][]byte, error) {
	if len(f) < 6 || f[0] != 0x16 {
		return nil, errors.New("not a handshake record")
	}
	payloadEnd := 5 + int(binary.BigEndian.Uint16(f[3:5]))
	if payloadEnd != len(f) {
		return nil, errors.New("flight is not exactly one record")
	}
	bounds := append([]int{5}, cuts...)
	bounds = append(bounds, payloadEnd)
	var out [][]byte
	for i := 0; i+1 < len(bounds); i++ {
		a, b := bounds[i], bounds[i+1]
		if a < 5 || b <= a || b > payloadEnd {
			return nil, errors.New("bad cut points")
		}
		rec := []byte{0x16, f[1], f[2], 0, 0}
		binary.BigEndian.PutUint16(rec[3:5], uint16(b-a))
		out = append(out, append(rec, f[a:b]...))
	}
	return out, nil
}

func cutsInSNI(f []byte, n int) []int {
	start, end, ok := sniRange(f)
	if !ok || end-start < n+1 {
		start, end = 6, 6+n+8
		if end >= len(f) {
			return nil
		}
	}
	set := map[int]bool{}
	for len(set) < n {
		set[start+1+rand.IntN(end-start-1)] = true
	}
	cuts := make([]int, 0, n)
	for c := range set {
		cuts = append(cuts, c)
	}
	for i := 1; i < len(cuts); i++ {
		for j := i; j > 0 && cuts[j] < cuts[j-1]; j-- {
			cuts[j], cuts[j-1] = cuts[j-1], cuts[j]
		}
	}
	return cuts
}

func jitter() time.Duration { return time.Duration(8+rand.IntN(40)) * time.Millisecond }

func writeSegments(c net.Conn, pieces [][]byte) error {
	for i, piece := range pieces {
		if i > 0 {
			time.Sleep(jitter())
		}
		if _, err := c.Write(piece); err != nil {
			return err
		}
	}
	return nil
}

func concat(parts [][]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func DesyncUpstreams() []Upstream {
	v4 := []Upstream{
		{Name: "self: SNI-midpoint split (tls_split)", LocalDNS: true, Send: func(c net.Conn, f []byte) error {
			return SendTLSSplit(c, f, false)
		}},
		{Name: "self: SNI split over 2 TCP segments", LocalDNS: true, Send: func(c net.Conn, f []byte) error {
			cuts := cutsInSNI(f, 1)
			if len(cuts) == 0 {
				_, err := c.Write(f)
				return err
			}
			return writeSegments(c, [][]byte{f[:cuts[0]], f[cuts[0]:]})
		}},
		{Name: "self: SNI split over 2 TLS records", LocalDNS: true, Send: func(c net.Conn, f []byte) error {
			recs, err := splitRecords(f, cutsInSNI(f, 1))
			if err != nil {
				_, werr := c.Write(f)
				return werr
			}
			_, err = c.Write(concat(recs))
			return err
		}},
		{Name: "self: TLS records and TCP segments", LocalDNS: true, Send: func(c net.Conn, f []byte) error {
			recs, err := splitRecords(f, cutsInSNI(f, 1))
			if err != nil {
				_, werr := c.Write(f)
				return werr
			}
			return writeSegments(c, recs)
		}},
	}
	out := append([]Upstream(nil), v4...)
	for i := range out {
		out[i].Rank = 3
	}
	for _, u := range v4[1:3] {
		u.Name = "self6: " + u.Name[len("self: "):]
		u.Network, u.Rank = "tcp6", 3
		out = append(out, u)
	}
	out = append(out, recordVersionUpstreams()...)
	out = append(out, shapeUpstreams()...)
	out = append(out, packetDesyncUpstreams()...)
	return out
}

func newerRecords(flight []byte, cuts []int) []byte {
	records, err := splitRecords(flight, cuts)
	if err != nil {
		return flight
	}
	for _, record := range records {
		record[2] = 4
	}
	return concat(records)
}

func SendNewerRecord(c net.Conn, f []byte) error {
	_, err := c.Write(newerRecords(f, nil))
	return err
}

func sendNewerSplitRecords(c net.Conn, f []byte) error {
	_, err := c.Write(newerRecords(f, cutsInSNI(f, 1)))
	return err
}

var googleDomains = []string{"youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com",
	"ggpht.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "google.com"}

func under(domains ...string) func(string) bool {
	return func(host string) bool {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		return slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
	}
}

func sendFarRecord(c net.Conn, f []byte) error {
	records, err := splitRecords(f, nil)
	if err != nil {
		_, err = c.Write(f)
		return err
	}
	records[0][2] = 0xff
	_, err = c.Write(records[0])
	return err
}

func recordVersionUpstreams() []Upstream {
	siblings := func(name, edge string, domains ...string) Upstream {
		return Upstream{Name: "self: " + name, LocalDNS: true, Family: FamilyRecVer, Via: edge,
			Send: sendNewerSplitRecords, Match: under(domains...)}
	}
	return []Upstream{
		{Name: "self: newer record version", LocalDNS: true, Rank: 1, Family: FamilyRecVer, Send: SendNewerRecord},
		{Name: "self: newer record version, two records", LocalDNS: true, Rank: 1, Family: FamilyRecVer, Send: sendNewerSplitRecords},
		{Name: "self: far record version", LocalDNS: true, Rank: 2, Family: FamilyRecVer, Send: sendFarRecord},
		siblings("Instagram server address", "www.instagram.com", "cdninstagram.com", "instagram.com"),
		siblings("Facebook server address", "www.facebook.com", "fbcdn.net"),
	}
}

func shapeUpstreams() []Upstream {
	around := []shapePoint{{'s', -5}, {'s', 0}, {'s', 5}, {'e', 0}, {'e', 5}}
	return []Upstream{
		{Name: "self: warning alert first", LocalDNS: true, Rank: 1, Family: FamilyAlert, Match: under(googleDomains...), Send: Shape{Alert: true}.send},
		{Name: "self: split handshake header", LocalDNS: true, Rank: 1, Family: FamilyShape, Send: Shape{Cuts: []shapePoint{{'h', 1}}}.send},
		{Name: "self: short records around the name", LocalDNS: true, Rank: 2, Family: FamilyShape, Send: Shape{Cuts: around}.send},
	}
}

// packetDesyncUpstreams adds the non-root Linux/Android packet families to
// the live race: MSG_ZEROCOPY decoy SNI spoofing (Decoy222) and oob.0
// urgent-byte splitting for IPv6 blacklist firewalls. Each family is only
// offered where the OS/kernel can actually run it, and its Send falls back
// to a plain ClientHello write when the strategy fails before any byte was
// sent; a partially sent flight is never rewritten.
func packetDesyncUpstreams() []Upstream {
	var out []Upstream
	if packetdesync.ZeroCopySupported() {
		out = append(out, Upstream{
			Name: "self: MSG_ZEROCOPY decoy SNI (zerocopy)", LocalDNS: true, Rank: 3, Family: FamilyFake,
			Send: func(c net.Conn, f []byte) error {
				return sendPacketDesync(c, f, func(tc *net.TCPConn) error {
					cfg := packetdesync.ResolveZeroCopyTTL(context.Background(), packetdesync.ZeroCopyConfig{}, "", nil)
					return packetdesync.SendZeroCopyDecoy(tc, f, cfg)
				})
			},
		}, Upstream{
			Name: "self: zerocopy decoy + newer record version", LocalDNS: true, Rank: 2, Family: FamilyFake,
			Send: func(c net.Conn, f []byte) error {
				newer := newerRecords(f, nil)
				return sendPacketDesync(c, newer, func(tc *net.TCPConn) error {
					cfg := packetdesync.ResolveZeroCopyTTL(context.Background(), packetdesync.ZeroCopyConfig{}, "", nil)
					return packetdesync.SendZeroCopyDecoy(tc, newer, cfg)
				})
			},
		})
	}
	if packetdesync.OOBSupported() {
		out = append(out, Upstream{
			Name: "self6: oob.0 urgent-byte split", LocalDNS: true, Network: "tcp6", Rank: 3, Family: FamilyOOB,
			Send: func(c net.Conn, f []byte) error {
				return sendPacketDesync(c, f, func(tc *net.TCPConn) error {
					return packetdesync.SendOOBSplit(tc, f)
				})
			},
		})
	}
	return out
}

func sendPacketDesync(c net.Conn, f []byte, send func(*net.TCPConn) error) error {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		_, err := c.Write(f)
		return err
	}
	// The short-TTL decoy is meant to expire before a public destination;
	// on loopback/LAN it would reach the server and poison the handshake,
	// so packet families only engage for public unicast destinations.
	if addr, ok := tc.RemoteAddr().(*net.TCPAddr); ok && addr.IP != nil &&
		(!addr.IP.IsGlobalUnicast() || addr.IP.IsPrivate()) {
		_, err := c.Write(f)
		return err
	}
	return packetDesyncSend(c, tc, f, send)
}

func packetDesyncSend(c net.Conn, tc *net.TCPConn, f []byte, send func(*net.TCPConn) error) error {
	if err := send(tc); err != nil {
		if errors.Is(err, packetdesync.ErrHelloPartiallySent) {
			return err
		}
		// Nothing reached the wire (unsupported kernel/OS, decoy build
		// failure, socket option refused): clean plain fallback.
		_, werr := c.Write(f)
		return werr
	}
	return nil
}

func PlainUpstreams() []Upstream {
	return []Upstream{
		{Name: "plain: no cutting", LocalDNS: true, Rank: 0},
		{Name: "plain6: no cutting over IPv6", LocalDNS: true, Network: "tcp6", Rank: 1},
	}
}
