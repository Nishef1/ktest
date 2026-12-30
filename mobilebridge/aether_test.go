package mobilebridge

import (
	"encoding/json"
	"github.com/Nishef1/ktest/internal/tlsshape"
	"strings"
	"testing"
)

func TestAetherCatalogPreservesAndroidModeAndIdentityBoundaries(t *testing.T) {
	for _, mode := range []string{"psiphon", "windscribe-aether", "tor"} {
		raw, err := AetherProfileCatalog(mode, "auto")
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Profiles []struct {
				Method     string `json:"method"`
				Identities []struct {
					Protocol string `json:"protocol"`
				} `json:"identities"`
			} `json:"profiles"`
		}
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			t.Fatal(err)
		}
		if len(report.Profiles) == 0 {
			t.Fatal("shared transport inventory missing")
		}
		for _, profile := range report.Profiles {
			switch mode {
			case "psiphon":
				if profile.Method != "psiphon" && profile.Method != "psiphon-cdn" && profile.Method != "psiphon-warp" {
					t.Fatal("non-Psiphon profile escaped mode filter")
				}
			case "tor":
				if profile.Method != "tor" || len(profile.Identities) != 0 {
					t.Fatal("Tor inherited WARP identity or method")
				}
			case "windscribe-aether":
				if profile.Method == "psiphon" || profile.Method == "psiphon-cdn" || profile.Method == "tor" {
					t.Fatal("Windscribe WARP carrier inherited Tor/Psiphon")
				}
			}
		}
	}
	for _, tc := range [][2]string{{"windscribe", "auto"}, {"unknown", "auto"}, {"psiphon", "wireguard"}, {"tor", "masque-h2"}, {"aether", "unknown"}} {
		if _, err := AetherProfileCatalog(tc[0], tc[1]); err == nil {
			t.Fatalf("invalid mode/method accepted: %v", tc)
		}
	}
}

func TestAndroidAutomaticAetherMethodDescribesVerifiedWarpFailover(t *testing.T) {
	raw, err := AetherProfileCatalog("aether", "auto")
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Methods []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"methods"`
		Note string `json:"note"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, choice := range result.Methods {
		if choice.ID == "auto" {
			found = true
			if choice.Title != "Automatic (tries Aether transports)" {
				t.Fatalf("Android Auto method label is inaccurate: %q", choice.Title)
			}
		}
	}
	if !found || !strings.Contains(result.Note, "retries independent WARP transports") {
		t.Fatalf("inaccurate automatic method description: %+v", result)
	}
}

func TestRegisterAetherIdentityKindValidationPrecedesNativeBundle(t *testing.T) {
	if _, err := RegisterAetherIdentityKind("", "", "", "invalid"); err == nil {
		t.Fatal("unsupported key type accepted")
	}
	if _, err := RegisterAetherIdentityKind("", "", "", "both"); err == nil {
		t.Fatal("invalid private directory accepted")
	}
}

func TestValidateAetherTransportForMethod(t *testing.T) {
	if err := ValidateAetherTransportForMethod("masque-h3", "DE", "auto", "auto"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAetherTransportForMethod("masque-h3", "socks5://127.0.0.1:1080", "auto", "auto"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAetherTransportForMethod("masque-h2", "DE", "auto", "auto"); err == nil {
		t.Fatal("masque-h2 must reject handshake-via")
	}
	if err := ValidateAetherTransportForMethod("gool-h2", "off", "NL", "auto"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAetherTransportForMethod("masque-h3", "off", "NL", "auto"); err == nil {
		t.Fatal("masque must reject nat64")
	}
	if err := ValidateAetherTransportForMethod("auto", "DE", "GB", "auto"); err != nil {
		t.Fatal("auto race must accept both", err)
	}
}

func TestValidateAetherTLSMultiSNI(t *testing.T) {
	if err := ValidateAetherTLS("firefox", "chatgpt.com,www.chess.com,cloudflareinsights.com", "auto"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAetherTLS("auto", "chatgpt.com,1.1.1.1", "auto"); err == nil {
		t.Fatal("multi-SNI with IP must be rejected")
	}
	if got := tlsshape.PreferredFingerprint("masque-h2", false); got != "firefox" {
		t.Fatalf("IPv4 masque-h2 preferred fingerprint = %q, want firefox", got)
	}
}
