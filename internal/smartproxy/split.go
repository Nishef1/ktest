package smartproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/splitpreset"
)

var splitFake4 = netip.MustParsePrefix("198.19.0.0/16")
var splitFake6 = netip.MustParsePrefix("2001:2:0:ffff::/64")
var splitPoison = netip.MustParsePrefix("10.10.34.0/24")

// Reserve identities across reconnects within the process. A stale address
// cannot be reassigned to another name while an Android DNS cache holds it.
var splitIdentities = struct {
	sync.Mutex
	byName map[string]netip.Addr
	used   map[netip.Addr]bool
}{byName: map[string]netip.Addr{}, used: map[netip.Addr]bool{}}

// SplitPolicy is owned by one Android VPN session. Only explicit rules can
// open a direct socket. Real shared CDN addresses are never learned as bypasses.
type SplitPolicy struct {
	iran   *splitpreset.DomainSet
	exact  map[string]bool
	suffix []string
	cidrs  []netip.Prefix
	lan    bool
	mu     sync.Mutex
	byName map[string]netip.Addr
	byIP   map[netip.Addr]string
}

func NewSplitPolicy(domains, cidrs string, lan bool) (*SplitPolicy, error) {
	p := &SplitPolicy{exact: map[string]bool{}, lan: lan, byName: map[string]netip.Addr{}, byIP: map[netip.Addr]string{}}
	fields := func(raw string) []string {
		return strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == '\n' || c == '\r' || c == ' ' || c == '\t' })
	}
	for _, raw := range fields(domains) {
		if raw == splitpreset.Marker {
			p.iran = splitpreset.IranSet()
			continue
		}
		raw = strings.ToLower(strings.TrimSuffix(raw, "."))
		name := strings.TrimPrefix(raw, "*.")
		if len(name) > 253 || (!strings.Contains(name, ".") && raw != "*.ir") {
			return nil, fmt.Errorf("invalid split domain %q", raw)
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return nil, fmt.Errorf("use CIDR for IP %q", raw)
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, fmt.Errorf("invalid split domain %q", raw)
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return nil, fmt.Errorf("invalid split domain %q", raw)
				}
			}
		}
		if raw != name {
			p.suffix = append(p.suffix, "."+name)
		} else {
			p.exact[name] = true
		}
	}
	for _, raw := range fields(cidrs) {
		pr, err := netip.ParsePrefix(raw)
		if err != nil || pr.Bits() == 0 || pr != pr.Masked() || pr.Addr().Is4In6() ||
			pr.Overlaps(splitFake4) || pr.Overlaps(splitFake6) {
			return nil, fmt.Errorf("invalid or reserved split CIDR %q", raw)
		}
		p.cidrs = append(p.cidrs, pr)
	}
	if len(p.exact)+len(p.suffix)+len(p.cidrs) > 1024 {
		return nil, errors.New("too many split rules")
	}
	if len(p.exact)+len(p.suffix)+len(p.cidrs) == 0 && !lan && p.iran == nil {
		return nil, nil
	}
	return p, nil
}

func (p *SplitPolicy) matchesName(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if p.iran != nil && p.iran.Matches(name) {
		return true
	}
	if p.exact[name] {
		return true
	}
	for _, suffix := range p.suffix {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func splitFake(ip netip.Addr) bool {
	return splitFake4.Contains(ip) || splitFake6.Contains(ip)
}

func splitSafeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() &&
		!splitFake(ip) && !splitPoison.Contains(ip)
}

// target returns a direct target and the address family. Unknown synthetic
// addresses must be rejected, never repurposed as real or shared IP routes.
func (p *SplitPolicy) target(host string) (name, family string, direct, reject bool) {
	if p == nil {
		return "", "", false, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host, "", p.matchesName(host), false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		family = "4"
	} else {
		family = "6"
	}
	if splitFake(ip) {
		p.mu.Lock()
		name = p.byIP[ip]
		p.mu.Unlock()
		return name, family, name != "", name == ""
	}
	if !splitSafeIP(ip) {
		return "", "", false, false
	}
	if p.lan && ip.IsPrivate() {
		return host, family, true, false
	}
	for _, pr := range p.cidrs {
		if pr.Contains(ip) {
			return host, family, true, false
		}
	}
	return "", "", false, false
}

// fake allocates stable addresses for this session, without eviction or reuse.
// Random allocation avoids sequential cross-session aliasing; TTL is short.
func (p *SplitPolicy) fake(name string, v6 bool) (netip.Addr, error) {
	key := name + "/4"
	if v6 {
		key = name + "/6"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ip, ok := p.byName[key]; ok {
		return ip, nil
	}
	if len(p.byIP) >= 4096 {
		return netip.Addr{}, errors.New("split DNS mapping capacity exhausted")
	}
	splitIdentities.Lock()
	defer splitIdentities.Unlock()
	if ip, ok := splitIdentities.byName[key]; ok {
		p.byName[key], p.byIP[ip] = ip, name
		return ip, nil
	}
	if len(splitIdentities.used) >= 32768 {
		return netip.Addr{}, errors.New("process split DNS identity capacity exhausted")
	}
	for i := 0; i < 64; i++ {
		var bytes [16]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			return netip.Addr{}, err
		}
		var ip netip.Addr
		if v6 {
			copy(bytes[:8], []byte{0x20, 1, 0, 2, 0, 0, 0xff, 0xff})
			ip = netip.AddrFrom16(bytes)
		} else {
			ip = netip.AddrFrom4([4]byte{198, 19, bytes[0], bytes[1]})
		}
		if !splitIdentities.used[ip] {
			splitIdentities.used[ip], splitIdentities.byName[key] = true, ip
			p.byName[key], p.byIP[ip] = ip, name
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("split DNS allocation collision")
}

func (p *SplitPolicy) exchange(next func(context.Context, []byte) ([]byte, error)) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, query []byte) ([]byte, error) {
		end, err := dnsQuestionEnd(query)
		if err != nil || query[2]&0xf8 != 0 {
			return nil, errors.New("invalid split DNS query")
		}
		var labels []string
		for o := 12; query[o] != 0; o += int(query[o]) + 1 {
			labels = append(labels, string(query[o+1:o+1+int(query[o])]))
		}
		name := strings.ToLower(strings.Join(labels, "."))
		typ := binary.BigEndian.Uint16(query[end-4 : end-2])
		class := binary.BigEndian.Uint16(query[end-2 : end])
		if class != 1 || !p.matchesName(name) || (typ != 1 && typ != 28) {
			if next == nil {
				return nil, errors.New("packet DNS unavailable")
			}
			return next(ctx, query)
		}
		response := append([]byte(nil), query[:end]...)
		response[2], response[3] = 0x80|query[2]&1, 0x80
		clear(response[6:12])
		ip, err := p.fake(name, typ == 28)
		if err != nil {
			return nil, err
		}
		response[7] = 1
		response = append(response, 0xc0, 0x0c, byte(typ>>8), byte(typ), 0, 1, 0, 0, 0, 15, 0, byte(len(ip.AsSlice())))
		return append(response, ip.AsSlice()...), nil
	}
}

// Android excludes KTest's own UID from the VPN. Resolve only an explicitly
// bypassed destination on that network, then dial a validated numeric address.
func (p *Proxy) splitDial(ctx context.Context, network, name, port, family string) (net.Conn, error) {
	if p.singleFamily() {
		if p.cfg.DestinationFamily == "ipv4" {
			family = "4"
		} else {
			family = "6"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(name); err == nil {
		ips = []netip.Addr{ip}
	} else {
		var err error
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip"+family, name)
		if err != nil {
			return nil, err
		}
	}
	var last error = errors.New("no safe direct destination address")
	for _, ip := range ips {
		ip = ip.Unmap()
		if !splitSafeIP(ip) || family == "4" && !ip.Is4() || family == "6" && ip.Is4() {
			continue
		}
		conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network+family, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func (p *Proxy) serveSplitTCP(ctx context.Context, client net.Conn, name, port, family string) {
	conn, err := p.splitDial(ctx, "tcp", name, port, family)
	if err != nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipe(client, conn)
}
