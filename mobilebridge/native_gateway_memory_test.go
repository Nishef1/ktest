package mobilebridge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestGatewayMemorySeparatesCarrierAndFamily(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "lastconn.toml")
	h2 := &nativeGatewayMemory{key: "network", live: live, saved: filepath.Join(dir, "h2.json"), carrier: "masque-h2"}
	h3 := &nativeGatewayMemory{key: "network", live: live, saved: filepath.Join(dir, "h3.json"), carrier: "masque-h3"}
	write := func(r gatewayRing) {
		t.Helper()
		data, err := toml.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(live, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(gatewayRing{Peer: "1.1.1.1:443", Carrier: "masque-h2", Recent: []string{"[2606:4700:103::1]:443"}})
	h2.saveVerified()
	write(gatewayRing{Peer: "1.0.0.1:443", Carrier: "masque-h3"})
	h3.saveVerified()
	h2.restore()
	var got gatewayRing
	raw, err := os.ReadFile(live)
	if err != nil || toml.Unmarshal(raw, &got) != nil || got.Peer != "1.1.1.1:443" || len(got.Recent) != 1 {
		t.Fatalf("H2/family isolation: %+v, %v", got, err)
	}
	h3.restore()
	raw, _ = os.ReadFile(live)
	if err := toml.Unmarshal(raw, &got); err != nil || got.Peer != "1.0.0.1:443" {
		t.Fatalf("H3 isolation: %+v, %v", got, err)
	}
	h2.key = "other-network-or-key"
	if h2.fresh() {
		t.Fatal("stale scope accepted")
	}
}
