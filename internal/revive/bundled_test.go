package revive

import (
	"encoding/json"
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
