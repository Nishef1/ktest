package systemtun

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Nishef1/ktest/internal/splitpreset"
)

// BuildConfig is intentionally TCP-first and fail-closed for unspecified UDP.
// It blocks traffic targeting the TUN's own gateway to prevent known Windows
// routing loops. Outbound packet injection remains in the already-running
// Xray/ByeDPI process; this layer only transparently forwards the traffic.
func BuildConfig(socksPort int, physicalNIC string) ([]byte, error) {
	if socksPort < 1 || socksPort > 65535 {
		return nil, errors.New("invalid local SOCKS port")
	}
	if physicalNIC == "" {
		return nil, errors.New("physical interface is required to prevent routing loops")
	}
	root := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "ktest-tun", "interface_name": "ktest-tun",
			"address":    []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"auto_route": true, "strict_route": true, "dns_mode": "hijack",
			"stack": "gvisor",
		}},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "https", "tag": "doh", "server": "8.8.8.8", "path": "/dns-query", "detour": "socks"},
			},
			"final": "doh", "strategy": "prefer_ipv4",
		},
		"outbounds": []any{
			map[string]any{"type": "socks", "tag": "socks", "server": "127.0.0.1", "server_port": socksPort, "version": "5", "network": "tcp"},
			map[string]any{"type": "direct", "tag": "physical", "bind_interface": physicalNIC},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"port": 53, "action": "hijack-dns"},
				map[string]any{"ip_cidr": []string{"172.19.0.0/30", "fdfe:dcba:9876::/126"}, "action": "reject", "method": "drop"},
				map[string]any{"process_name": []string{"xray.exe", "ciadpi.exe"}, "action": "route", "outbound": "physical"},
				map[string]any{"ip_is_private": true, "action": "route", "outbound": "physical"},
				map[string]any{"network": "udp", "action": "reject", "method": "default", "no_drop": true},
			},
			"final": "socks",
		},
	}
	return json.MarshalIndent(root, "", "  ")
}

// Options describes a system-wide tunnel that feeds the ktest Connect proxy.
type Options struct {
	// DestinationFamily applies to public managed destinations. LAN and the
	// exact helper processes remain exempt; this is not a persistent kill switch.
	DestinationFamily string
	// SocksPort is the local SOCKS5 port of the proxy that carries everything.
	SocksPort int
	// PhysicalNIC is the real network interface; sockets that must not enter the
	// tunnel are bound to it.
	PhysicalNIC string
	// DirectProcesses leave on the physical interface untouched: the proxy
	// itself and the cores it runs, otherwise their own connections would be
	// routed back into the tunnel and loop.
	DirectProcesses []string
	// DirectProcessPaths matches the exact executables launched by ktest.
	// This avoids exempting unrelated programs that share a helper's filename.
	DirectProcessPaths []string
	// User bypasses are separate from mandatory core bootstrap exemptions.
	BypassProcessPaths []string
	BypassDomains      []string
	BypassCIDRs        []string
	DisableLANBypass   bool
	StrictDNS          bool
	PlainDNS           bool // explicit -no-doh compatibility; never used by strict DNS
	// UDP sends non-DNS UDP (QUIC, games, calls) to the proxy's SOCKS5 UDP
	// ASSOCIATE instead of rejecting it. Only for modes whose every
	// destination rides an exit that relays UDP (Aether: verified 2026-10-21,
	// v2.3.2 carries UDP over MASQUE H2); elsewhere a rejection lets
	// applications fall back to TCP at once instead of timing out.
	UDP bool
	// BlockPageCIDRs are private ranges that a poisoning resolver answers with
	// (Iran: 10.10.34.0/24). They are not the LAN; they go to the proxy, which
	// recovers the real name from the TLS SNI.
	BlockPageCIDRs []string
}

// DefaultBlockPage is the block-page range seen on Iranian networks.
var DefaultBlockPage = []string{"10.10.34.0/24"}

// BuildSystemConfig builds the sing-box configuration of the system-wide
// tunnel. Names are answered with fake addresses from a private pool and mapped
// back when the connection arrives, so the proxy always receives the real host
// name and the (poisoned or filtered) DNS is never consulted by applications.
// Unless o.UDP, UDP other than DNS is rejected with ICMP port unreachable so
// that applications can fall back to TCP without waiting for a silent timeout.
func BuildSystemConfig(o Options) ([]byte, error) {
	if o.DestinationFamily != "" && o.DestinationFamily != "both" && o.DestinationFamily != "ipv4" && o.DestinationFamily != "ipv6" {
		return nil, errors.New("invalid destination family")
	}
	singleFamily := o.DestinationFamily == "ipv4" || o.DestinationFamily == "ipv6"
	if o.PlainDNS && (o.StrictDNS || singleFamily) {
		return nil, errors.New("strict DNS requires encrypted packet DNS")
	}
	if o.SocksPort < 1 || o.SocksPort > 65535 {
		return nil, errors.New("invalid local SOCKS port")
	}
	if o.PhysicalNIC == "" {
		return nil, errors.New("physical interface is required to prevent routing loops")
	}
	if len(o.DirectProcesses) == 0 && len(o.DirectProcessPaths) == 0 {
		return nil, errors.New("the proxy's own executables must be exempt from the tunnel, or it would loop")
	}
	if err := ValidateBypass(o.BypassProcessPaths, o.BypassDomains, o.BypassCIDRs); err != nil {
		return nil, err
	}
	block := o.BlockPageCIDRs
	if block == nil {
		block = DefaultBlockPage
	}
	rules := []any{}
	// Exact paths first. A malicious or unrelated executable named aether.exe
	// must not inherit the physical-route exemption of our bundled core.
	if len(o.DirectProcessPaths) > 0 {
		rules = append(rules, map[string]any{"process_path": o.DirectProcessPaths, "action": "route", "outbound": "physical"})
	}
	if len(o.DirectProcesses) > 0 {
		rules = append(rules, map[string]any{"process_name": o.DirectProcesses, "action": "route", "outbound": "physical"})
	}
	rules = append(rules,
		map[string]any{"ip_cidr": []string{"172.19.0.0/30", "fdfe:dcba:9876::/126"}, "action": "reject", "method": "drop"},
		map[string]any{"port": 53, "action": "hijack-dns"},
	)
	if len(block) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": block, "action": "route", "outbound": "ktest"})
	}
	// Only explicit user rules can select the physical outbound. DNS interception
	// and the poisoned-address guard above remain higher priority.
	var exact, suffix []string
	for _, domain := range o.BypassDomains {
		if domain == splitpreset.Marker {
			suffix = append(suffix, ".ir")
			suffix = append(suffix, splitpreset.IranSet().Names()...)
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			// Leading dot matches descendants, not unrelated lookalikes.
			suffix = append(suffix, strings.TrimPrefix(domain, "*"))
		} else {
			exact = append(exact, domain)
		}
	}
	if len(exact) > 0 {
		rules = append(rules, map[string]any{"domain": exact, "action": "route", "outbound": "physical"})
	}
	if len(suffix) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": suffix, "action": "route", "outbound": "physical"})
	}
	if len(o.BypassProcessPaths) > 0 {
		rules = append(rules, map[string]any{"process_path": o.BypassProcessPaths, "action": "route", "outbound": "physical"})
	}
	// Preserve both fake-IP pools ahead of the private/LAN exemption.
	// Capture both address families even in single-family mode: omitting an
	// OS route would let an incompatible application use the physical NIC.
	rules = append(rules, map[string]any{"ip_cidr": []string{"198.18.0.0/15", "2001:2::/48"}, "action": "route", "outbound": "ktest"})
	if len(o.BypassCIDRs) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": o.BypassCIDRs, "action": "route", "outbound": "physical"})
	}
	if !o.DisableLANBypass {
		rules = append(rules, map[string]any{"ip_is_private": true, "action": "route", "outbound": "physical"})
	}
	if singleFamily {
		blockedVersion := 6
		if o.DestinationFamily == "ipv6" {
			blockedVersion = 4
		}
		rules = append(rules, map[string]any{"ip_version": blockedVersion, "action": "reject", "method": "default", "no_drop": true})
	}
	ktest := map[string]any{"type": "socks", "tag": "ktest", "server": "127.0.0.1", "server_port": o.SocksPort, "version": "5", "network": "tcp"}
	if o.UDP {
		// Both networks: UDP reaches the proxy as SOCKS5 UDP ASSOCIATE,
		// whose policy decides per destination (never a direct UDP socket).
		delete(ktest, "network")
	} else {
		rules = append(rules, map[string]any{"network": "udp", "action": "reject", "method": "default", "no_drop": true})
	}
	dnsServers := []any{
		map[string]any{"type": "local", "tag": "local"},
		map[string]any{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"},
	}
	dnsRules := []any{}
	// A/AAAA are synthetic; all other captured queries must use the existing
	// packet DNS path, rather than the Windows system resolver.
	dnsServers = append(dnsServers, map[string]any{"type": "tcp", "tag": "ktest-dns", "server": "1.1.1.1", "server_port": 53, "detour": "ktest"})
	dnsFinal := "ktest-dns"
	if o.PlainDNS {
		dnsFinal = "local"
	}
	if singleFamily {
		blockedQuery := "AAAA"
		if o.DestinationFamily == "ipv6" {
			blockedQuery = "A"
		}
		dnsRules = append(dnsRules, map[string]any{"query_type": []string{blockedQuery}, "action": "predefined", "rcode": "NOERROR"})
	}
	dnsRules = append(dnsRules, map[string]any{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "fake"})
	root := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{"servers": dnsServers, "rules": dnsRules, "final": dnsFinal},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "ktest-tun", "interface_name": "ktest-tun",
			"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			// Strict route installs session-scoped WFP DNS protection. Keep it
			// opt-in for dual-stack until native bootstrap compatibility is proven.
			"auto_route": true, "strict_route": singleFamily || o.StrictDNS, "dns_mode": "hijack", "stack": "gvisor",
		}},
		"outbounds": []any{
			ktest,
			map[string]any{"type": "direct", "tag": "physical", "bind_interface": o.PhysicalNIC},
		},
		"route": map[string]any{"rules": rules, "final": "ktest", "auto_detect_interface": true, "default_domain_resolver": dnsFinal},
	}
	return json.MarshalIndent(root, "", "  ")
}

// ValidateBypass deliberately accepts exact DNS names, exact Windows executable
// paths and canonical CIDRs only. Never expand DNS names into shared CDN IPs.
func ValidateBypass(paths, domains, cidrs []string) error {
	for _, path := range paths {
		if len(path) < 7 || !(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z') || path[1] != ':' || path[2] != '\\' ||
			!strings.HasSuffix(strings.ToLower(path), ".exe") || strings.ContainsAny(path, "*?\r\n") {
			return fmt.Errorf("bypass process requires an absolute Windows executable path: %q", path)
		}
	}
	for _, domain := range domains {
		if domain == splitpreset.Marker {
			continue
		}
		iranTLD := domain == "*.ir"
		domain = strings.TrimPrefix(domain, "*.")
		if len(domain) > 253 || (!strings.Contains(domain, ".") && !iranTLD) || domain != strings.ToLower(domain) {
			return fmt.Errorf("bypass requires an exact lowercase DNS name: %q", domain)
		}
		if _, err := netip.ParseAddr(domain); err == nil {
			return fmt.Errorf("use bypass CIDR for IP literals: %q", domain)
		}
		for _, label := range strings.Split(domain, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("invalid bypass domain: %q", domain)
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return fmt.Errorf("invalid bypass domain: %q", domain)
				}
			}
		}
	}
	for _, cidr := range cidrs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || p.Bits() == 0 || p != p.Masked() {
			return fmt.Errorf("bypass requires a canonical non-default CIDR: %q", cidr)
		}
	}
	return nil
}
