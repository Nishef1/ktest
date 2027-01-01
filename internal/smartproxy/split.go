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

var splitIdentities = struct {
	sync.Mutex
	byName map[string]netip.Addr
	used   map[netip.Addr]bool
}{byName: map[string]netip.Addr{}, used: map[netip.Addr]bool{}}

type SplitPolicy struct {
	blocked *SplitPolicy
	iran    *splitpreset.DomainSet
	exact   map[string]bool
	suffix  []string
	cidrs   []netip.Prefix
	lan     bool
	mu      sync.Mutex
	byIP    map[netip.Addr]string
}

func NewSplitPolicy(domains, cidrs string, lan bool) (*SplitPolicy, error) {
	p := &SplitPolicy{exact: map[string]bool{}, lan: lan, byIP: map[netip.Addr]string{}}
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

func NewSplitPolicyWithBlock(domains, cidrs string, lan bool, blockedDomains, blockedCIDRs string) (*SplitPolicy, error) {
	direct, err := NewSplitPolicy(domains, cidrs, lan)
	if err != nil {
		return nil, err
	}
	blocked, err := NewSplitPolicy(blockedDomains, blockedCIDRs, false)
	if err != nil {
		return nil, err
	}
	if blocked == nil {
		return direct, nil
	}
	if blocked.iran != nil {
		return nil, errors.New("Iran preset is not a block rule")
	}
	if direct == nil {
		direct = &SplitPolicy{exact: map[string]bool{}, byIP: map[netip.Addr]string{}}
	}
	for name := range blocked.exact {
		if direct.exact[name] {
			return nil, fmt.Errorf("%s is in both Direct and Block", name)
		}
	}
	for _, a := range blocked.suffix {
		for _, b := range direct.suffix {
			if a == b {
				return nil, fmt.Errorf("*%s is in both Direct and Block", a)
			}
		}
	}
	for _, a := range blocked.cidrs {
		for _, b := range direct.cidrs {
			if a == b {
				return nil, fmt.Errorf("%s is in both Direct and Block", a)
			}
		}
	}
	// Identical rules are rejected above. For partial overlaps (including
	// suffixes and nested CIDRs), Block takes precedence over Direct.
	direct.blocked = blocked
	return direct, nil
}

func (p *SplitPolicy) blockedName(name string) bool {
	return p.blocked != nil && p.blocked.matchesName(name)
}

func (p *SplitPolicy) blockedIP(ip netip.Addr) bool {
	if p.blocked != nil {
		for _, prefix := range p.blocked.cidrs {
			if prefix.Contains(ip) {
				return true
			}
		}
	}
	return false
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

func (p *SplitPolicy) target(host string) (name, family string, direct, reject bool) {
	if p == nil {
		return "", "", false, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if p.blockedName(host) {
			return host, "", false, true
		}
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
		return name, family, name != "" && !p.blockedName(name), name == "" || p.blockedName(name)
	}
	if p.blockedIP(ip) {
		return host, family, false, true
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

func (p *SplitPolicy) fake(name string, v6 bool) (netip.Addr, error) {
	key := name + "/4"
	if v6 {
		key = name + "/6"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	splitIdentities.Lock()
	defer splitIdentities.Unlock()
	if ip, ok := splitIdentities.byName[key]; ok {
		p.byIP[ip] = name
		return ip, nil
	}
	if len(splitIdentities.used) >= 32768 {
		return netip.Addr{}, errors.New("process split DNS identity capacity exhausted")
	}
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return netip.Addr{}, err
	}
	copy(bytes[:8], []byte{0x20, 1, 0, 2, 0, 0, 0xff, 0xff})
	start := binary.BigEndian.Uint16(bytes[14:])
	stride := binary.BigEndian.Uint16(bytes[12:14]) | 1
	for i := 0; i < 65536; i++ {
		offset := start + uint16(i)*stride
		var ip netip.Addr
		if v6 {
			binary.BigEndian.PutUint16(bytes[14:], offset)
			ip = netip.AddrFrom16(bytes)
		} else {
			if offset == 0 || offset == 65535 {
				continue
			}
			ip = netip.AddrFrom4([4]byte{198, 19, byte(offset >> 8), byte(offset)})
		}
		if !splitIdentities.used[ip] {
			splitIdentities.used[ip], splitIdentities.byName[key] = true, ip
			p.byIP[ip] = name
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("split DNS allocation collision")
}

func (p *SplitPolicy) exchange(next func(context.Context, []byte) ([]byte, error)) func(context.Context, []byte) ([]byte, error) {
	if next == nil {
		next = func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("packet DNS unavailable")
		}
	}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		end, err := dnsQuestionEnd(query)
		if err != nil || query[2]&0xf8 != 0 {
			return nil, errors.New("invalid split DNS query")
		}
		typ := binary.BigEndian.Uint16(query[end-4 : end-2])
		class := binary.BigEndian.Uint16(query[end-2 : end])
		if class != 1 || (p.blocked == nil && (typ != 1 && typ != 28 || p.iran == nil && len(p.exact) == 0 && len(p.suffix) == 0)) {
			return next(ctx, query)
		}
		var nameBuilder strings.Builder
		nameBuilder.Grow(end - 17)
		for o := 12; query[o] != 0; o += int(query[o]) + 1 {
			label := query[o+1 : o+1+int(query[o])]
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
					return next(ctx, query)
				}
			}
			if o != 12 {
				nameBuilder.WriteByte('.')
			}
			nameBuilder.Write(label)
		}
		name := strings.ToLower(nameBuilder.String())
		if p.blockedName(name) {
			response := append([]byte(nil), query[:end]...)
			response[2], response[3] = 0x80|query[2]&1, 0x83
			clear(response[6:12])
			return response, nil
		}
		if (typ != 1 && typ != 28) || !p.matchesName(name) {
			return next(ctx, query)
		}
		ip, err := p.fake(name, typ == 28)
		if err != nil {
			response := append([]byte(nil), query[:end]...)
			response[2], response[3] = 0x80|query[2]&1, 0x82
			clear(response[6:12])
			return response, nil
		}
		addr := ip.AsSlice()
		response := make([]byte, end, end+12+len(addr))
		copy(response, query[:end])
		response[2], response[3] = 0x80|query[2]&1, 0x80
		clear(response[6:12])
		response[7] = 1
		response = append(response, 0xc0, 0x0c, byte(typ>>8), byte(typ), 0, 1, 0, 0, 0, 15, 0, byte(len(addr)))
		return append(response, addr...), nil
	}
}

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
	resolved := false
	if ip, err := netip.ParseAddr(name); err == nil {
		ips = []netip.Addr{ip}
	} else if mapped := p.mapped(name); len(mapped) > 0 {
		ips = mapped
	} else {
		resolved = true
		var err error
		ips, err = p.lookupDirect(ctx, "ip"+family, name)
		if err != nil {
			return nil, err
		}
	}
	var last error = errors.New("no safe direct destination address")
	for _, ip := range ips {
		ip = ip.Unmap()
		if (p.cfg.Split != nil && p.cfg.Split.blockedIP(ip)) || !splitSafeIP(ip) || resolved && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) ||
			family == "4" && !ip.Is4() || family == "6" && ip.Is4() {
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
