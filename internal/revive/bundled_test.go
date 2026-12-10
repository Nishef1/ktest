package revive

import (
	"encoding/json"
	"reflect"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPinnedServerlessVariants(t *testing.T) {
	for _, variant := range []string{"A", "B", "OOB"} {
		t.Run(variant, func(t *testing.T) {
			data, err := SelectPinnedProfileOnPort(variant, 11813)
			if err != nil {
				t.Fatal(err)
			}
			var value struct {
				Remarks string `json:"remarks"`
				Version struct {
					Min string `json:"min"`
				} `json:"version"`
				Inbounds []struct {
					Listen string `json:"listen"`
					Port   int    `json:"port"`
				} `json:"inbounds"`
			}
			if err := json.Unmarshal(data, &value); err != nil {
				t.Fatal(err)
			}
			if value.Version.Min != "26.11.23" || len(value.Inbounds) != 1 ||
				value.Inbounds[0].Listen != "127.0.0.1" || value.Inbounds[0].Port != 11813 {
				t.Fatalf("unsafe pinned profile: %+v", value)
			}
		})
	}
}

func TestPortableSubscriptionMatchesEmbeddedUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Serverless-for-Iran.json")
	if err := os.WriteFile(path, pinnedServerlessV65, 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedSubscriptionFile(path); err != nil {
		t.Fatal(err)
	}
	modified := append([]byte(nil), pinnedServerlessV65...)
	modified[len(modified)-1] ^= 1
	if err := os.WriteFile(path, modified, 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedSubscriptionFile(path); err == nil {
		t.Fatal("modified portable profile was accepted")
	}
}

func TestManualServerlessConfigWithXray(t *testing.T) {
	bin := os.Getenv("KTEST_XRAY_BIN")
	if bin == "" {
		t.Skip("KTEST_XRAY_BIN not configured")
	}
	for _, variant := range []string{"A", "B", "OOB"} {
		t.Run(variant, func(t *testing.T) {
			payload, err := SelectPinnedProfileForFamily(variant, 19001, "both")
			if err != nil {
				t.Fatal(err)
			}
			payload, err = WithManualDNS(payload, "1.1.1.1:53")
			if err != nil {
				t.Fatal(err)
			}
			payload, err = WithManualFragment(payload, variant, "16-32", "2-5", false)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "run", "-test", "-c", path)
			cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(bin))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Xray rejected manual %s profile: %v: %s", variant, err, output)
			}
		})
	}
}

func TestPinnedServerlessFamiliesAndNativeParser(t *testing.T) {
	bin := os.Getenv("KTEST_XRAY_BIN")
	dir := t.TempDir()
	for _, variant := range []string{"A", "B", "OOB"} {
		for _, family := range []string{"both", "ipv4", "ipv6"} {
			for _, manual := range []bool{false, true} {
				raw, err := SelectPinnedProfileForFamily(variant, DefaultPort, family)
				if err != nil {
					t.Fatal(err)
				}
				if manual {
					raw, err = WithManualDNS(raw, "9.9.9.9:53")
					if err != nil {
						t.Fatal(err)
					}
				}
				var cfg struct {
					DNS struct {
						QueryStrategy string `json:"queryStrategy"`
						Servers       []struct {
							Address string `json:"address"`
						} `json:"servers"`
					} `json:"dns"`
				}
				if err := json.Unmarshal(raw, &cfg); err != nil {
					t.Fatal(err)
				}
				want := map[string]string{"both": "UseSystem", "ipv4": "UseIPv4", "ipv6": "UseIPv6"}[family]
				fake := false
				for _, server := range cfg.DNS.Servers {
					fake = fake || server.Address == "fakedns"
				}
				if cfg.DNS.QueryStrategy != want || fake != (family == "both") {
					t.Fatalf("%s/%s: DNS family policy or FakeDNS mismatch", variant, family)
				}
				if bin == "" {
					continue
				}
				path := filepath.Join(dir, "serverless.json")
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(bin, "run", "-test", "-c", path)
				cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(bin))
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s/%s manual=%v: native parser: %v: %s", variant, family, manual, err, out)
				}
			}
		}
	}
}

func TestNativeServerlessTUNPreservesProfile(t *testing.T) {
	for _, variant := range []string{"A", "B", "OOB"} {
		for _, manual := range []bool{false, true} {
			raw, err := SelectPinnedProfileForFamily(variant, DefaultPort, "both")
			if err != nil {
				t.Fatal(err)
			}
			if manual {
				raw, err = WithManualDNS(raw, "9.9.9.9:53")
				if err != nil {
					t.Fatal(err)
				}
			}
			tun, err := TunProfile(raw, 1500)
			if err != nil {
				t.Fatal(err)
			}
			var before, after map[string]json.RawMessage
			if err := json.Unmarshal(raw, &before); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(tun, &after); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"dns", "outbounds", "routing", "policy"} {
				var a, b any
				if json.Unmarshal(before[key], &a) != nil || json.Unmarshal(after[key], &b) != nil || !reflect.DeepEqual(a, b) {
					t.Fatalf("%s: native TUN changed %s", variant, key)
				}
			}
			var in []struct {
				Protocol string          `json:"protocol"`
				Tag      string          `json:"tag"`
				Sniffing json.RawMessage `json:"sniffing"`
				Port     int             `json:"port"`
			}
			if err := json.Unmarshal(after["inbounds"], &in); err != nil || len(in) != 1 ||
				in[0].Protocol != "tun" || in[0].Tag != "mixed-in" || in[0].Port != 0 {
				t.Fatalf("%s: invalid native TUN inbound: %s, %v", variant, after["inbounds"], err)
			}
			var original []struct {
				Sniffing json.RawMessage `json:"sniffing"`
			}
			if err := json.Unmarshal(before["inbounds"], &original); err != nil || len(original) != 1 {
				t.Fatal("missing original inbound")
			}
			var originalSniff, tunSniff any
			if json.Unmarshal(original[0].Sniffing, &originalSniff) != nil || json.Unmarshal(in[0].Sniffing, &tunSniff) != nil || !reflect.DeepEqual(originalSniff, tunSniff) {
				t.Fatalf("%s: original sniffing not preserved", variant)
			}
			if bin := os.Getenv("KTEST_XRAY_BIN"); bin != "" {
				path := filepath.Join(t.TempDir(), "tun.json")
				if err := os.WriteFile(path, tun, 0600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(bin, "run", "-test", "-c", path)
				cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(bin))
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s: Xray rejected native TUN: %v: %s", variant, err, out)
				}
			}
		}
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		raw, err := SelectPinnedProfileForFamily("A", DefaultPort, family)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := TunProfile(raw, 1500); err == nil {
			t.Fatalf("native TUN bypassed %s family policy", family)
		}
	}
}
