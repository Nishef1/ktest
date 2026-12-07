package revive

import (
	"encoding/json"
	"testing"
)

func TestDNSBootstrapPreservesOriginalFallback(t *testing.T) {
	source := []byte("[{\"remarks\":\"Serverless-v52-fragB\",\"dns\":{\"servers\":[{\"address\":\"fakedns\",\"domains\":[\"domain:ir\"]},{\"tag\":\"no-filter-dns\",\"address\":\"https://cloudflare-dns.com/dns-query\",\"timeoutMs\":12000,\"finalQuery\":true},{\"tag\":\"domestic-dns\",\"address\":\"localhost\",\"domains\":[\"domain:ir\"],\"finalQuery\":true}]},\"inbounds\":[{\"protocol\":\"mixed\"}]}]")
	out, err := SelectProfile(source, "B")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	var dns struct {
		Servers []map[string]any
	}
	if err := json.Unmarshal(root["dns"], &dns); err != nil {
		t.Fatal(err)
	}
	ss := dns.Servers
	if len(ss) != 5 || ss[1]["address"] != "localhost" ||
		ss[2]["address"] != "https://dns.google/dns-query" ||
		ss[2]["finalQuery"] != false ||
		ss[3]["address"] != "https://cloudflare-dns.com/dns-query" ||
		ss[3]["timeoutMs"] != float64(4500) {
		t.Fatalf("invalid DNS chain: %+v", ss)
	}
	for _, d := range ss[1]["domains"].([]any) {
		if d == "domain:youtube.com" {
			t.Fatal("do not route YouTube to the local resolver by default")
		}
	}
}

func TestMissingDNSRemainsMissing(t *testing.T) {
	out, err := SelectProfile([]byte("{\"remarks\":\"fragB\",\"inbounds\":[{\"protocol\":\"mixed\"}]}"), "B")
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(out, &data); err != nil {
		t.Fatal(err)
	}
	if len(data["dns"]) != 0 {
		t.Fatal("DNS invented for an unrelated config")
	}
}

func TestGoogleDNSVerifiedFallbackIsLastResortBeforeCloudflare(t *testing.T) {
	data := []byte("{\"remarks\":\"fragB\",\"dns\":{\"servers\":[{\"address\":\"fakedns\"},{\"tag\":\"no-filter-dns\",\"address\":\"https://cloudflare-dns.com/dns-query\",\"finalQuery\":true}]},\"inbounds\":[{\"protocol\":\"mixed\"}]}")
	for _, mode := range []string{"udp", "tcp"} {
		out, err := SelectProfileWithDNS(data, "B", mode)
		if err != nil {
			t.Fatal(err)
		}
		var root map[string]any
		if err := json.Unmarshal(out, &root); err != nil {
			t.Fatal(err)
		}
		dns := root["dns"].(map[string]any)
		servers := dns["servers"].([]any)
		want := "8.8.8.8"
		if mode == "tcp" {
			want = "tcp://8.8.8.8"
		}
		lastResort := servers[3].(map[string]any)
		cloudflare := servers[4].(map[string]any)
		if len(servers) != 5 || lastResort["address"] != want ||
			lastResort["tag"] != "domestic-dns" ||
			cloudflare["address"] != "https://cloudflare-dns.com/dns-query" {
			t.Fatalf("mode %s: unexpected fallback %v", mode, servers)
		}
	}
}

func TestDNSPreflightOnlyForLegacyServerless(t *testing.T) {
	old := []byte(`{"dns":{"servers":[{"address":"https://cloudflare-dns.com/dns-query"}]}}`)
	modern := []byte(`{"dns":{"servers":[{"address":"h2c+one://cloudflare-dns.com/dns-query"},{"address":"localhost"}]}}`)
	if !needsLegacyDNSBootstrap(old) {
		t.Fatal("legacy DNS fallback was not recognized")
	}
	if needsLegacyDNSBootstrap(modern) || needsLegacyDNSBootstrap([]byte(`{}`)) {
		t.Fatal("modern or absent DNS unexpectedly triggers startup probe")
	}
}


func TestManualDNSAcrossPinnedVariantsAndFamilies(t *testing.T) {
	for _, variant := range []string{"A", "B", "OOB"} {
		for _, family := range []string{"both", "ipv4", "ipv6"} {
			payload, err := SelectPinnedProfileForFamily(variant, 19001, family)
			if err != nil {
				t.Fatal(err)
			}
			out, err := WithManualDNS(payload, "[2606:4700::1111]:5353")
			if err != nil {
				t.Fatal(err)
			}
			var config map[string]any
			if err := json.Unmarshal(out, &config); err != nil {
				t.Fatal(err)
			}
			dns := config["dns"].(map[string]any)
			real := 0
			for _, item := range dns["servers"].([]any) {
				server := item.(map[string]any)
				if server["address"] == "fakedns" {
					continue
				}
				if server["address"] != "2606:4700::1111" || server["port"] != float64(5353) || server["tag"] != "domestic-dns" {
					t.Fatalf("%s/%s: incorrect manual resolver %+v", variant, family, server)
				}
				real++
			}
			if real == 0 || dns["hosts"] == nil {
				t.Fatalf("%s/%s: missing resolver or pinned hosts", variant, family)
			}
		}
	}
}


func TestManualFragmentAcrossServerlessABAndOff(t *testing.T) {
	for _, variant := range []string{"A", "B", "OOB"} {
		payload, err := SelectPinnedProfileForFamily(variant, 19001, "both")
		if err != nil {
			t.Fatal(err)
		}
		for _, off := range []bool{false, true} {
			out, err := WithManualFragment(payload, variant, "16-32", "2-5", off)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "OOB" {
				if string(out) != string(payload) {
					t.Fatal("changed the separate OOB strategy")
				}
				continue
			}
			var root map[string]any
			if err := json.Unmarshal(out, &root); err != nil {
				t.Fatal(err)
			}
			routes := 0
			for _, item := range root["outbounds"].([]any) {
				o := item.(map[string]any)
				tag, _ := o["tag"].(string)
				if len(tag) < len("tcp-fragment-tls") || tag[:len("tcp-fragment-tls")] != "tcp-fragment-tls" {
					continue
				}
				routes++
				masks := o["streamSettings"].(map[string]any)["finalmask"].(map[string]any)["tcp"].([]any)
				count := 0
				for _, entry := range masks {
					m := entry.(map[string]any)
					if m["type"] != "fragment" {
						continue
					}
					count++
					s := m["settings"].(map[string]any)
					if s["lengths"].([]any)[0] != "16-32" || s["delays"].([]any)[0] != "2-5" {
						t.Fatalf("%s ignored manual fragment: %+v", tag, s)
					}
				}
				if (off && count != 0) || (!off && count != 1) {
					t.Fatalf("%s/off=%v: %d fragment masks", tag, off, count)
				}
			}
			if routes == 0 {
				t.Fatal("no fragment routes checked")
			}
		}
	}
}
