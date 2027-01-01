package systemtun

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nishef1/ktest/internal/splitpreset"
)

func TestSystemConfigKeepsOwnProcessesOutOfTheTunnelAndMapsNamesBack(t *testing.T) {
	buf, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe", "xray.exe"}})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Final   string           `json:"final"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(buf, &root); err != nil {
		t.Fatal(err)
	}
	if root.Route.Rules[0]["outbound"] != "physical" || root.Route.Rules[0]["process_name"] == nil {
		t.Fatalf("own processes must be the first rule: %s", buf)
	}
	hijack, block, resolve, private := -1, -1, -1, -1
	for i, r := range root.Route.Rules {
		if r["action"] == "hijack-dns" {
			hijack = i
		}
		if r["action"] == "resolve" && r["server"] == "ktest-dns" {
			resolve = i
		}
		if cidr, ok := r["ip_cidr"].([]any); ok && len(cidr) == 1 && cidr[0] == "10.10.34.0/24" {
			block = i
		}
		if r["ip_is_private"] == true {
			private = i
		}
	}
	if hijack < 1 {
		t.Fatalf("DNS hijack missing or before the exemption: %s", buf)
	}
	if block < 0 || resolve < 0 || private < 0 || block > resolve || resolve > private {
		t.Fatalf("DNS and private routing order is unsafe: block=%d resolve=%d private=%d", block, resolve, private)
	}
	if root.Route.Final != "ktest" || root.DNS.Final != "ktest-dns" {
		t.Fatalf("final routes: %s", buf)
	}
	fake := false
	for _, s := range root.DNS.Servers {
		fake = fake || s["type"] == "fakeip"
	}
	if !fake {
		t.Fatalf("no fake-IP server: %s", buf)
	}
}

func TestSystemConfigRefusesToLoop(t *testing.T) {
	if _, err := BuildSystemConfig(Options{SocksPort: 10800, DirectProcesses: []string{"ktest.exe"}}); err == nil {
		t.Fatal("must require an explicit physical interface")
	}
	if _, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet"}); err == nil {
		t.Fatal("a tunnel without exempt processes would loop")
	}
	if _, err := BuildSystemConfig(Options{SocksPort: 0, PhysicalNIC: "Ethernet", DirectProcesses: []string{"x"}}); err == nil {
		t.Fatal("bad port accepted")
	}
}

func TestUDPRejectionSignalsFailureWithoutWaitingForTimeouts(t *testing.T) {
	buf, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe"}})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(buf, &root); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range root.Route.Rules {
		if r["network"] == "udp" {
			found = true
			if r["action"] != "reject" || r["method"] != "default" || r["no_drop"] != true {
				t.Fatalf("UDP must stay blocked with immediate ICMP feedback: %s", buf)
			}
		}
	}
	if !found {
		t.Fatal("UDP restriction missing")
	}
}

func TestSystemConfigExactProcessPathExemptions(t *testing.T) {
	paths := []string{`C:\Users\Me\ktest.exe`, `C:\ktest\cores\aether.exe`, `C:\ktest\cores\sing-box.exe`}
	buf, err := BuildSystemConfig(Options{
		SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcessPaths: paths,
	})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(buf, &root); err != nil {
		t.Fatal(err)
	}
	if len(root.Route.Rules) < 3 || root.Route.Rules[0]["process_path"] == nil {
		t.Fatalf("absolute-process rules missing: %s", buf)
	}
	for _, rule := range root.Route.Rules {
		if rule["process_name"] != nil {
			t.Fatalf("basename grants unrelated processes a bypass: %s", buf)
		}
	}
	if root.Route.Rules[1]["action"] != "reject" || root.Route.Rules[2]["action"] != "hijack-dns" {
		t.Fatalf("loop/DNS rules must follow process exemptions: %s", buf)
	}
}

func TestSystemConfigCarriesUDPOnlyWhenAsked(t *testing.T) {
	for _, udp := range []bool{false, true} {
		buf, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe"}, UDP: udp})
		if err != nil {
			t.Fatal(err)
		}
		var root struct {
			Outbounds []map[string]any `json:"outbounds"`
			Route     struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(buf, &root); err != nil {
			t.Fatal(err)
		}
		rejects := false
		for _, r := range root.Route.Rules {
			rejects = rejects || (r["network"] == "udp" && r["action"] == "reject")
		}
		_, tcpOnly := root.Outbounds[0]["network"]
		if rejects == udp || tcpOnly == udp {
			t.Fatalf("UDP=%v: reject rule=%v, TCP-only SOCKS outbound=%v\n%s", udp, rejects, tcpOnly, buf)
		}
	}
}

func TestProductionTunDestinationFamilies(t *testing.T) {
	for _, family := range []string{"both", "ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) {
			data, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet",
				DirectProcesses: []string{"ktest.exe"}, DestinationFamily: family})
			if err != nil {
				t.Fatal(err)
			}
			var root struct {
				DNS struct {
					Servers []map[string]any `json:"servers"`
					Rules   []map[string]any `json:"rules"`
					Final   string           `json:"final"`
				} `json:"dns"`
				Inbounds []map[string]any `json:"inbounds"`
				Route    struct {
					Rules []map[string]any `json:"rules"`
				} `json:"route"`
			}
			if err := json.Unmarshal(data, &root); err != nil {
				t.Fatal(err)
			}
			if len(root.Inbounds) != 1 || len(root.Inbounds[0]["address"].([]any)) != 2 {
				t.Fatal("both families must be captured by the TUN")
			}
			if root.Inbounds[0]["strict_route"] != (family != "both") {
				t.Fatal("strict mode must use strict routes")
			}
			if root.DNS.Servers[1]["inet6_range"] != "2001:2::/48" {
				t.Fatal("IPv6 FakeIP pool missing")
			}
			resolveStrategy := ""
			for _, rule := range root.Route.Rules {
				if rule["action"] == "resolve" && rule["server"] == "ktest-dns" {
					resolveStrategy, _ = rule["strategy"].(string)
				}
			}
			if family == "ipv4" && resolveStrategy != "ipv4_only" ||
				family == "ipv6" && resolveStrategy != "ipv6_only" ||
				family == "both" && resolveStrategy != "" {
				t.Fatalf("wrong FakeIP resolve strategy for %s: %q", family, resolveStrategy)
			}
			if family == "both" {
				if root.DNS.Rules[0]["action"] != "route" {
					t.Fatal("dual family must not suppress A or AAAA")
				}
				return
			}
			query, version := "AAAA", float64(6)
			if family == "ipv6" {
				query, version = "A", 4
			}
			if root.DNS.Rules[0]["action"] != "predefined" ||
				root.DNS.Rules[0]["query_type"].([]any)[0] != query || root.DNS.Final != "ktest-dns" {
				t.Fatal("single-family DNS policy did not suppress the opposite family")
			}
			found := false
			for _, rule := range root.Route.Rules {
				if rule["ip_version"] == version && rule["action"] == "reject" {
					found = true
				}
			}
			if !found {
				t.Fatal("incompatible literal destinations were not rejected")
			}
		})
	}
	if _, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe"}, DestinationFamily: "invalid"}); err == nil {
		t.Fatal("invalid family accepted")
	}
}

func TestExplicitSplitBypassRules(t *testing.T) {
	data, err := BuildSystemConfig(Options{SocksPort: 10808, PhysicalNIC: "Ethernet",
		DirectProcesses: []string{"ktest.exe"}, BypassProcessPaths: []string{`C:\Apps\browser.exe`},
		BypassDomains: []string{"bank.example"}, BypassCIDRs: []string{"203.0.113.4/32"}})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any
			Final string
		}
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hijack, domains, apps, cidrs := -1, -1, -1, -1
	for i, rule := range root.Route.Rules {
		if rule["action"] == "hijack-dns" {
			hijack = i
		}
		if rule["outbound"] != "physical" {
			continue
		}
		if rule["domain"] != nil {
			domains = i
		}
		if rule["process_path"] != nil {
			apps = i
		}
		if values, ok := rule["ip_cidr"].([]any); ok && len(values) == 1 && values[0] == "203.0.113.4/32" {
			cidrs = i
		}
	}
	if hijack < 0 || domains <= hijack || apps <= hijack || cidrs <= apps || root.Route.Final != "ktest" {
		t.Fatalf("unsafe user bypass order: %s", data)
	}
	for _, bad := range []string{"*.example", "https://bank.example", "127.0.0.1", "example."} {
		if ValidateBypass(nil, []string{bad}, nil) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if ValidateBypass([]string{"browser.exe"}, nil, nil) == nil {
		t.Fatal("accepted basename")
	}
	if ValidateBypass(nil, nil, []string{"0.0.0.0/0"}) == nil {
		t.Fatal("accepted default route")
	}
}

func TestSplitSuffixLANAndStrictDNS(t *testing.T) {
	data, err := BuildSystemConfig(Options{SocksPort: 10808, PhysicalNIC: "Ethernet",
		DirectProcesses: []string{"ktest.exe"}, BypassDomains: []string{"*.bank.example"},
		DisableLANBypass: true, StrictDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Inbounds []map[string]any
		Route    struct {
			Rules []map[string]any
		}
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if root.Inbounds[0]["strict_route"] != true {
		t.Fatal("strict DNS not enabled")
	}
	found := false
	for _, rule := range root.Route.Rules {
		if rule["ip_is_private"] == true {
			t.Fatal("unexpected LAN exemption")
		}
		if names, ok := rule["domain_suffix"].([]any); ok && len(names) == 1 && names[0] == ".bank.example" {
			found = rule["outbound"] == "physical"
		}
	}
	if !found {
		t.Fatal("missing boundary-scoped suffix")
	}
}

func TestIranTLDUsesBoundarySuffix(t *testing.T) {
	data, err := BuildSystemConfig(Options{SocksPort: 10808, PhysicalNIC: "Ethernet",
		DirectProcesses: []string{"ktest.exe"}, BypassDomains: []string{"*.ir"}})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any
		}
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	for _, rule := range root.Route.Rules {
		if names, ok := rule["domain_suffix"].([]any); ok && len(names) == 1 && names[0] == ".ir" {
			if rule["outbound"] != "physical" {
				t.Fatal("Iran suffix is not direct")
			}
			return
		}
	}
	t.Fatal("missing Iran suffix")
}

func TestFullIranPresetReachesWindowsRouting(t *testing.T) {
	data, err := BuildSystemConfig(Options{SocksPort: 10808, PhysicalNIC: "Ethernet",
		DirectProcesses: []string{"ktest.exe"}, BypassDomains: []string{splitpreset.Marker}})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any
		}
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	matched := map[string]bool{}
	for _, rule := range root.Route.Rules {
		if rule["outbound"] == "physical" {
			if names, ok := rule["domain_suffix"].([]any); ok {
				for _, name := range names {
					matched[name.(string)] = true
				}
			}
		}
	}
	if len(matched) != 57558 || !matched[".ir"] {
		t.Fatal("incomplete Windows domain set", len(matched))
	}
	for _, name := range splitpreset.IranSet().Names() {
		if !matched[name] {
			t.Fatal("missing Windows rule", name)
		}
	}
}

func TestThreeWayRoutingRules(t *testing.T) {
	r := RoutingRules{
		Block:   RuleTargets{Domains: []string{"blocked.example"}, CIDRs: []string{"192.0.2.0/24"}},
		Tunnel:  RuleTargets{Domains: []string{"tunnel.example"}},
		Default: "direct",
	}
	buf, err := BuildSystemConfig(Options{SocksPort: 10800, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe"}, Routing: r})
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(buf, &root); err != nil {
		t.Fatal(err)
	}
	block, tunnel := -1, -1
	for i, rule := range root.Route.Rules {
		if names, ok := rule["domain"].([]any); ok && len(names) == 1 {
			if names[0] == "blocked.example" && rule["action"] == "reject" {
				block = i
			}
			if names[0] == "tunnel.example" && rule["outbound"] == "ktest" {
				tunnel = i
			}
		}
	}
	if block < 0 || tunnel <= block || root.Route.Final != "physical" {
		t.Fatalf("invalid rule order or default: %s", buf)
	}
	if err := r.Validate(nil, []string{"blocked.example"}, nil); err == nil {
		t.Fatal("duplicate cross-mode target accepted")
	}
}

func TestOfficialSingBoxAcceptsThreeWayRouting(t *testing.T) {
	bin := os.Getenv("KTEST_SINGBOX_BIN")
	if bin == "" {
		t.Skip("requires pinned sing-box")
	}
	for _, mode := range []string{"tunnel", "direct", "block"} {
		t.Run(mode, func(t *testing.T) {
			buf, err := BuildSystemConfig(Options{
				SocksPort: 10808, PhysicalNIC: "Ethernet", DirectProcesses: []string{"ktest.exe"},
				BypassDomains: []string{"direct.example"},
				Routing: RoutingRules{
					Tunnel:  RuleTargets{Apps: []string{`C:\test\tunnel.exe`}, Domains: []string{"tunnel.example"}, CIDRs: []string{"192.0.2.0/24"}},
					Block:   RuleTargets{Apps: []string{`C:\test\block.exe`}, Domains: []string{"*.blocked.example"}, CIDRs: []string{"198.51.100.0/24"}},
					Default: mode,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, buf, 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(bin, "check", "-c", path).CombinedOutput()
			if err != nil {
				t.Fatalf("sing-box rejected %s: %v\n%s", mode, err, out)
			}
		})
	}
}

func TestCarrierAddressesStayOutsideTheTunnel(t *testing.T) {
	got := carrierRoutes([]netip.Addr{
		netip.MustParseAddr("162.159.198.2"), netip.MustParseAddr("188.114.97.9"), netip.MustParseAddr("::ffff:188.114.97.9"),
		netip.MustParseAddr("2606:4700:103::1"), netip.MustParseAddr("127.0.0.1"), {},
	})
	want := []string{"162.159.192.0/21", "188.114.97.9/32", "2606:4700:103::1/128"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}
