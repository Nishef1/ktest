package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWindscribeServersMenuListsFreeFirstAndSavesEveryServer(t *testing.T) {
	base := t.TempDir()
	body := json.RawMessage(`{"data":[{"name":"Paidland","premium_only":1,"groups":[{"city":"Rich","nick":"Vault","nodes":[{"ip":"192.0.2.1","ip2":"192.0.2.2","hostname":"paid.example.com"}]}]},
		{"name":"Freeland","premium_only":0,"groups":[{"city":"Open","nick":"Door","wg_endpoint":"wg.example.com","nodes":[{"ip":"192.0.2.3","ip2":"192.0.2.4","hostname":"free.example.com"}]},
		{"city":"Locked","pro":1,"nodes":[]}]}]}`)
	raw, err := json.Marshal(map[string]wsCatalogList{"global": {Fetched: time.Now(), Body: body}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "cache", "windscribe-nodes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	term := scriptedTerminal(t)
	term.ui = plainTerm(&out)
	if !term.windscribeServersMenu(base, scripted("0")) {
		t.Fatal("menu reported closed input")
	}
	if !strings.Contains(out.String(), "Freeland - Open - Door") || strings.Contains(out.String(), "Paidland") {
		t.Fatalf("the screen should name only free locations: %s", out.String())
	}
	if !strings.Contains(out.String(), "3 locations, 1 free") {
		t.Fatalf("wrong count: %s", out.String())
	}
	saved, err := os.ReadFile(filepath.Join(base, "windscribe-servers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"paid.example.com", "free.example.com", "WireGuard wg.example.com", "192.0.2.4"} {
		if !strings.Contains(string(saved), want) {
			t.Fatalf("saved list lacks %q:\n%s", want, saved)
		}
	}
	if strings.Index(string(saved), "Freeland") > strings.Index(string(saved), "Paidland") {
		t.Fatal("free locations should come first")
	}
}
