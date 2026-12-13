package aether

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestManagedAetherLogHelper(t *testing.T) {
	if os.Getenv("KTEST_AETHER_LOG_HELPER") != "1" {
		return
	}
	fmt.Printf("filter=%s reprovision=%s", os.Getenv("RUST_LOG"), os.Getenv("AETHER_REPROVISION"))
	os.Exit(0)
}

func TestManagedLoggingSurvivesInheritedRustFilter(t *testing.T) {
	t.Setenv("KTEST_AETHER_LOG_HELPER", "1")
	t.Setenv("RUST_LOG", "warn")
	t.Setenv("AETHER_REPROVISION", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The test executable accepts -test.run, rather than Aether's CLI. An
	// argument after -- is still passed to the managed runner's logging policy.
	var output bytes.Buffer
	err := Run(ctx, os.Args[0], []string{"-test.run=^TestManagedAetherLogHelper$", "--", "--log-level", "info"}, &output)
	if err != nil || !strings.Contains(output.String(), "filter= reprovision=0") {
		t.Fatalf("shell logging overrides managed diagnostics: %v %s", err, output.String())
	}
	if os.Getenv("RUST_LOG") != "warn" || os.Getenv("AETHER_REPROVISION") != "1" {
		t.Fatal("managed launch changed the parent's environment")
	}
}

func TestManagedEnvironmentRejectsStaleNativeOverrides(t *testing.T) {
	t.Setenv("AETHER_MASQUE_SNI", "old.example.com")
	t.Setenv("AETHER_TLS_CIPHERS", "old")
	t.Setenv("AETHER_UPSTREAM", "socks5://127.0.0.1:5555")
	for _, entry := range managedEnvironment(nil) {
		if strings.HasPrefix(strings.ToUpper(entry), "AETHER_") && entry != "AETHER_REPROVISION=0" {
			t.Fatalf("unmanaged native setting leaked: %s", entry)
		}
	}
}

func TestRequestedMTUIsScopedToProfile(t *testing.T) {
	p := Profile{Label: "MASQUE · outer MTU 1400 through local anti-DPI"}
	if p.RequestedMTU() != "1400" || (Profile{Label: "WireGuard"}).RequestedMTU() != "" {
		t.Fatal("MTU not scoped to selected profile")
	}
	r, err := ParseRouteOptions(`{"masque_mtu":"1400","gool_mtu":"1280","mim_mtu":"auto"}`)
	if err != nil || r.MTUForTransport("masque-h2") != "1400" || r.MTUForTransport("gool-h3") != "1280" || r.MTUForTransport("wireguard") != "" {
		t.Fatal(r, err)
	}
}
