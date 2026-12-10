package systemtun

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Nishef1/ktest/internal/splitpreset"
)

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

type Options struct {
	DestinationFamily  string
	SocksPort          int
	PhysicalNIC        string
	DirectProcesses    []string
	DirectProcessPaths []string
	BypassProcessPaths []string
	BypassDomains      []string
	BypassCIDRs        []string
	DisableLANBypass   bool
	StrictDNS          bool
	PlainDNS           bool // explicit -no-doh compatibility; never used by strict DNS
	UDP                bool
	BlockPageCIDRs     []string
}

var DefaultBlockPage = []string{"10.10.34.0/24"}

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
	resolveFake := map[string]any{
		"ip_cidr": []string{"198.18.0.0/15", "2001:2::/48"},
		"action":  "resolve",
		"server":  "ktest-dns",
	}
	if o.DestinationFamily == "ipv4" {
		resolveFake["strategy"] = "ipv4_only"
	} else if o.DestinationFamily == "ipv6" {
		resolveFake["strategy"] = "ipv6_only"
	}
	rules = append(rules, resolveFake)
	var exact, suffix []string
	for _, domain := range o.BypassDomains {
		if domain == splitpreset.Marker {
			suffix = append(suffix, ".ir")
			suffix = append(suffix, splitpreset.IranSet().Names()...)
			continue
		}
		if strings.HasPrefix(domain, "*.") {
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
		delete(ktest, "network")
	} else {
		rules = append(rules, map[string]any{"network": "udp", "action": "reject", "method": "default", "no_drop": true})
	}
	dnsServers := []any{
		map[string]any{"type": "local", "tag": "local"},
		map[string]any{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15", "inet6_range": "2001:2::/48"},
	}
	dnsRules := []any{}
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
			"address":    []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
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
