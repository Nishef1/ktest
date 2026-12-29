package aether

import (
	"reflect"
	"testing"
)

func TestParseHandshakeVia(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"off", "", false},
		{"AUTO", "", false},
		{"de", "DE", false},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080", false},
		{"HTTP://proxy.example:8080", "http://proxy.example:8080", false},
		{"usa", "", true},
		{"socks5://user:pass@127.0.0.1:1080", "", true},
		{"ftp://127.0.0.1:21", "", true},
		{"socks5://127.0.0.1", "", true},
		{"http://127.0.0.1:99999", "", true},
	}
	for _, tc := range cases {
		got, err := ParseHandshakeVia(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseHandshakeVia(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseHandshakeVia(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateHandshakeViaForProfile(t *testing.T) {
	h3 := Profile{Label: "h3", Args: []string{"--masque", "--h3"}}
	h2 := Profile{Label: "h2", Args: []string{"--masque", "--h2"}}
	wg := Profile{Label: "wg", Args: []string{"--wg"}}

	if err := ValidateHandshakeViaForProfile(h3, "DE"); err != nil {
		t.Fatalf("expected masque-h3 to accept country code: %v", err)
	}
	if err := ValidateHandshakeViaForProfile(h3, "socks5://127.0.0.1:1080"); err != nil {
		t.Fatalf("expected masque-h3 to accept proxy URL: %v", err)
	}
	if err := ValidateHandshakeViaForProfile(h2, "DE"); err == nil {
		t.Fatal("expected masque-h2 to reject --handshake-via")
	}
	if err := ValidateHandshakeViaForProfile(wg, "DE"); err == nil {
		t.Fatal("expected wireguard to reject --handshake-via")
	}
	if err := ValidateHandshakeViaForProfile(h2, "off"); err != nil {
		t.Fatalf("expected off to be allowed everywhere: %v", err)
	}
}

func TestValidateNAT64ForProfile(t *testing.T) {
	goolH3 := Profile{Label: "g3", Args: []string{"--gool", "--h3"}}
	goolH2 := Profile{Label: "g2", Args: []string{"--gool", "--h2"}}
	masque := Profile{Label: "m3", Args: []string{"--masque", "--h3"}}

	for _, spec := range []string{"NL", "GB", "FI", "US", "NL,FI", "off", "auto", ""} {
		if err := ValidateNAT64ForProfile(goolH3, spec); err != nil {
			t.Errorf("gool-h3 should accept %q: %v", spec, err)
		}
	}
	if err := ValidateNAT64ForProfile(goolH2, "GB"); err != nil {
		t.Errorf("gool-h2 should accept GB: %v", err)
	}
	if err := ValidateNAT64ForProfile(goolH3, "DE"); err == nil {
		t.Error("expected DE to be rejected for --nat64")
	}
	if err := ValidateNAT64ForProfile(masque, "NL"); err == nil {
		t.Error("expected masque-h3 to reject --nat64")
	}
}

func TestParseMultiSNI(t *testing.T) {
	got, err := ParseMultiSNI("chatgpt.com, www.chess.com, CHATGPT.COM., cloudflareinsights.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"chatgpt.com", "www.chess.com", "cloudflareinsights.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if _, err := ParseMultiSNI("1.1.1.1"); err == nil {
		t.Error("expected IP to be rejected")
	}
	if _, err := ParseMultiSNI("https://chatgpt.com"); err == nil {
		t.Error("expected URL scheme to be rejected")
	}
}

func TestValidateTransportForMethod(t *testing.T) {
	handshake := TransportOptions{HandshakeVia: "DE"}
	if err := ValidateTransportForMethod("masque-h3", handshake); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTransportForMethod("auto", handshake); err != nil {
		t.Fatal("auto race must accept handshake-via", err)
	}
	for _, method := range []string{"masque-h2", "gool-h3", "wireguard", "wiw"} {
		if err := ValidateTransportForMethod(method, handshake); err == nil {
			t.Errorf("%s must reject --handshake-via", method)
		}
	}
	nat64 := TransportOptions{NAT64: "NL,GB"}
	for _, method := range []string{"gool-h2", "gool-h3", "auto"} {
		if err := ValidateTransportForMethod(method, nat64); err != nil {
			t.Errorf("%s must accept --nat64: %v", method, err)
		}
	}
	for _, method := range []string{"masque-h3", "masque-h2", "mim-h3"} {
		if err := ValidateTransportForMethod(method, nat64); err == nil {
			t.Errorf("%s must reject --nat64", method)
		}
	}
	if err := ValidateTransportForMethod("bogus", TransportOptions{}); err == nil {
		t.Fatal("unknown method must error")
	}
	if err := ValidateTransportForMethod("auto", TransportOptions{NAT64: "DE"}); err == nil {
		t.Fatal("unsupported NAT64 country must error even for auto")
	}
}

// Persistence round-trip: normalized handshake-via / NAT64 / multi-SNI
// values reload to themselves, so a saved menu choice is the choice the
// next launch validates and applies.
func TestTransportOptionsPersistenceRoundTrip(t *testing.T) {
	first, err := ParseTransportOptionsWithExit("de", "nl, gb", "auto", "auto")
	if err != nil {
		t.Fatal(err)
	}
	if first.HandshakeVia != "DE" || first.NAT64 != "NL,GB" {
		t.Fatalf("normalized = %+v", first)
	}
	second, err := ParseTransportOptionsWithExit(first.HandshakeVia, first.NAT64, first.Opener, first.GoolExitLoc)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("round trip changed options: %+v -> %+v", first, second)
	}
	// Off/auto spellings persist as the empty normalized form and back.
	off, err := ParseTransportOptions("off", "auto", "auto")
	if err != nil {
		t.Fatal(err)
	}
	if off.HandshakeVia != "" || off.NAT64 != "" {
		t.Fatalf("off/auto normalized = %+v", off)
	}
	if again, err := ParseTransportOptions(off.HandshakeVia, off.NAT64, off.Opener); err != nil || again != off {
		t.Fatalf("off/auto round trip: %+v, %v", again, err)
	}

	sni, err := NormalizeMultiSNI("ChatGPT.com, www.chess.com,cloudflareinsights.com, chatgpt.com")
	if err != nil {
		t.Fatal(err)
	}
	if sni != "chatgpt.com,www.chess.com,cloudflareinsights.com" {
		t.Fatalf("normalized SNI = %q", sni)
	}
	if again, err := NormalizeMultiSNI(sni); err != nil || again != sni {
		t.Fatalf("SNI round trip: %q, %v", again, err)
	}
	if auto, err := NormalizeMultiSNI(""); err != nil || auto != "auto" {
		t.Fatalf("empty SNI = %q, %v", auto, err)
	}
	if auto, err := NormalizeMultiSNI("auto"); err != nil || auto != "auto" {
		t.Fatalf("auto SNI = %q, %v", auto, err)
	}
}

func TestMultiSNICapAndDefaults(t *testing.T) {
	want := []string{"chatgpt.com", "www.chess.com", "cloudflareinsights.com"}
	if !reflect.DeepEqual(DefaultIPv4SNIs, want) {
		t.Fatalf("DefaultIPv4SNIs = %v, want %v", DefaultIPv4SNIs, want)
	}
	if _, err := ParseMultiSNI("a1.example.com,a2.example.com,a3.example.com,a4.example.com," +
		"a5.example.com,a6.example.com,a7.example.com,a8.example.com,a9.example.com," +
		"a10.example.com,a11.example.com,a12.example.com"); err != nil {
		t.Fatalf("12 names must be accepted: %v", err)
	}
	if _, err := ParseMultiSNI("a1.example.com,a2.example.com,a3.example.com,a4.example.com," +
		"a5.example.com,a6.example.com,a7.example.com,a8.example.com,a9.example.com," +
		"a10.example.com,a11.example.com,a12.example.com,a13.example.com"); err == nil {
		t.Fatal("13 names must exceed the multi-SNI cap")
	}
}
