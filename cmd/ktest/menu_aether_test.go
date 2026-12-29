package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// Menu parity + persistence: options 2 (multi-SNI), 6 (handshake-via) and
// 7 (NAT64) accept raw spellings, keep the in-memory options identical to
// the persisted normalized values, and a restart (loadPreferences) loads
// exactly those values back.
func TestAetherMenuPersistsHandshakeNAT64AndMultiSNI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	t.Setenv("KTEST_SETTINGS_FILE", path)
	var out bytes.Buffer
	term := &terminal{
		ui:           newTerm(&out),
		settings:     userSettings{Connect: map[string]string{}},
		settingsFile: path,
		options:      defaultConnectOptions(t.TempDir()),
	}
	lines := make(chan string, 16)
	for _, line := range []string{
		"2", "ChatGPT.com, www.chess.com, cloudflareinsights.com",
		"6", "de",
		"7", "nl, gb",
		"0",
	} {
		lines <- line
	}
	if !term.aetherTLSMenu(&input{lines: lines}) {
		t.Fatal("menu reported closed input")
	}
	if term.options.masqueSNI != "chatgpt.com,www.chess.com,cloudflareinsights.com" {
		t.Fatalf("in-memory SNI = %q", term.options.masqueSNI)
	}
	if term.options.aetherHandshakeVia != "DE" {
		t.Fatalf("in-memory handshake-via = %q, want normalized DE", term.options.aetherHandshakeVia)
	}
	if term.options.aetherNAT64 != "NL,GB" {
		t.Fatalf("in-memory NAT64 = %q, want normalized NL,GB", term.options.aetherNAT64)
	}
	// The settings summary must not hide custom handshake/NAT64 behind
	// an "auto" F&F summary.
	if summary := term.tlsChoiceSummary(); !strings.Contains(summary, "handshake DE") || !strings.Contains(summary, "NAT64 NL,GB") {
		t.Fatalf("summary hides custom transport options: %q", summary)
	}

	_, _, loaded, err := loadPreferences("package")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.masqueSNI != term.options.masqueSNI ||
		loaded.aetherHandshakeVia != term.options.aetherHandshakeVia ||
		loaded.aetherNAT64 != term.options.aetherNAT64 {
		t.Fatalf("restart loaded SNI=%q handshake=%q NAT64=%q, want %q / %q / %q",
			loaded.masqueSNI, loaded.aetherHandshakeVia, loaded.aetherNAT64,
			term.options.masqueSNI, term.options.aetherHandshakeVia, term.options.aetherNAT64)
	}
	opts, err := aetherTLSOptions(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Transport.HandshakeVia != "DE" || opts.Transport.NAT64 != "NL,GB" ||
		opts.SNI != "chatgpt.com,www.chess.com,cloudflareinsights.com" {
		t.Fatalf("reloaded options = %+v", opts)
	}
}

// A multi-SNI list over the core cap is refused in the menu and nothing
// is persisted for it.
func TestAetherMenuRejectsOverCapMultiSNI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	t.Setenv("KTEST_SETTINGS_FILE", path)
	var out bytes.Buffer
	term := &terminal{
		ui:           newTerm(&out),
		settings:     userSettings{Connect: map[string]string{}},
		settingsFile: path,
		options:      defaultConnectOptions(t.TempDir()),
	}
	lines := make(chan string, 8)
	lines <- "2"
	lines <- "a1.example.com,a2.example.com,a3.example.com,a4.example.com," +
		"a5.example.com,a6.example.com,a7.example.com,a8.example.com,a9.example.com," +
		"a10.example.com,a11.example.com,a12.example.com,a13.example.com"
	lines <- "0"
	if !term.aetherTLSMenu(&input{lines: lines}) {
		t.Fatal("menu reported closed input")
	}
	if term.options.masqueSNI != "" {
		t.Fatalf("over-cap SNI was kept in memory: %q", term.options.masqueSNI)
	}
	if _, saved := term.settings.Connect["masque-sni"]; saved {
		t.Fatalf("over-cap SNI was persisted: %v", term.settings.Connect)
	}
}
