package lantern

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnsureDeviceIDPersistsHex16(t *testing.T) {
	dir := t.TempDir()
	first, err := EnsureDeviceID(dir)
	if err != nil {
		t.Fatalf("EnsureDeviceID: %v", err)
	}
	if len(first) != 16 || !isHex(first) {
		t.Fatalf("expected 16 lowercase hex chars, got %q", first)
	}
	second, err := EnsureDeviceID(dir)
	if err != nil || second != first {
		t.Fatalf("expected persisted ID %q, got %q (err=%v)", first, second, err)
	}
}

func TestRankOutboundPrefersSalamanderAndVLESS(t *testing.T) {
	if RankOutbound("hysteria2x", "linode-de") >= RankOutbound("vless", "de") {
		t.Fatal("expected hysteria2x to outrank vless")
	}
	if RankOutbound("hysteria2", "linode-de") < weakRankCutoff {
		t.Fatal("expected plain Linode hysteria2 to be ranked weak")
	}
	if RankOutbound("hysteria2", "do-de") >= weakRankCutoff {
		t.Fatal("expected non-Linode hysteria2 to be usable")
	}
}

func TestNormalizeCountry(t *testing.T) {
	for _, empty := range []string{"", "auto", "ANY", "123", "D"} {
		if got := NormalizeCountry(empty); got != "" {
			t.Fatalf("NormalizeCountry(%q) = %q, want empty", empty, got)
		}
	}
	if got := NormalizeCountry(" nl "); got != "NL" {
		t.Fatalf("NormalizeCountry(' nl ') = %q, want NL", got)
	}
}

func sampleConfigJSON(t *testing.T) []byte {
	t.Helper()
	cfg := map[string]any{
		"options": map[string]any{
			"outbounds": []any{
				map[string]any{"tag": "linode-de-weak", "type": "hysteria2", "server": "1.1.1.1", "server_port": 443},
				map[string]any{"tag": "de-fast", "type": "hysteria2x", "server": "2.2.2.2", "server_port": 8443},
				map[string]any{"tag": "de-vless", "type": "vless", "server": "3.3.3.3", "server_port": 443},
				map[string]any{"tag": "nl-vless", "type": "vless", "server": "4.4.4.4", "server_port": 443},
			},
		},
		"outbound_locations": map[string]any{
			"linode-de-weak": map[string]any{"country_code": "DE"},
			"de-fast":        map[string]any{"country_code": "DE"},
			"de-vless":       map[string]any{"country_code": "DE"},
			"nl-vless":       map[string]any{"country_code": "NL"},
		},
		"bandit_report_tokens": map[string]any{
			"de-fast":  "tok-fast",
			"de-vless": "tok-vless",
			"nl-vless": "tok-nl",
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestListManagerMergesRanksCachesAndForgets(t *testing.T) {
	home := t.TempDir()
	data := t.TempDir()
	raw := sampleConfigJSON(t)
	var calls atomic.Int32 // Fetch runs concurrently

	mgr := NewListManager("", home, nil)
	mgr.Fetch = func(_ context.Context, dir string, _ LocalePair) error {
		calls.Add(1)
		if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "servers.json"), []byte(`[{"tag":"de-fast"},{"tag":"nl-vless"}]`), 0o600)
	}

	if !mgr.Prepare(context.Background(), "de", data) {
		t.Fatal("expected Prepare to succeed for DE")
	}
	if calls.Load() == 0 {
		t.Fatal("expected at least one fetch probe")
	}
	extracted, err := ExtractServersForCountry(data, "DE")
	if err != nil {
		t.Fatalf("ExtractServersForCountry: %v", err)
	}
	if len(extracted) != 2 || extracted[0].Tag != "de-fast" || extracted[1].Tag != "de-vless" {
		t.Fatalf("expected [de-fast de-vless], got %+v", extracted)
	}
	if extracted[0].Links["bandit_report_tokens"] != "tok-fast" {
		t.Fatalf("expected per-server token preserved, got %+v", extracted[0].Links)
	}

	// Second Prepare should hit cache without calling Fetch again.
	before := calls.Load()
	data2 := t.TempDir()
	if !mgr.Prepare(context.Background(), "DE", data2) {
		t.Fatal("expected cached Prepare to succeed")
	}
	if calls.Load() != before {
		t.Fatalf("expected cache hit (calls=%d), got %d", before, calls.Load())
	}

	// Forget clears cache and forces a fresh fetch.
	mgr.Forget("DE")
	data3 := t.TempDir()
	mgr.Now = func() time.Time { return time.Now() }
	if !mgr.Prepare(context.Background(), "DE", data3) {
		t.Fatal("expected post-Forget Prepare to succeed")
	}
	if calls.Load() <= before {
		t.Fatal("expected Forget to trigger a fresh fetch")
	}
}

func TestFindBinary(t *testing.T) {
	dir := t.TempDir()
	names := BinaryNames()
	target := filepath.Join(dir, names[0])
	if err := os.WriteFile(target, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := FindBinary(t.TempDir(), dir); got != target {
		t.Fatalf("FindBinary = %q, want %q", got, target)
	}
	if got := FindBinary(t.TempDir()); got != "" {
		t.Fatalf("expected empty when missing, got %q", got)
	}
}
