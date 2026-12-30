package mobilebridge

import (
	"testing"
)

func TestValidateDNSOverride(t *testing.T) {
	if got, err := ValidateDNSOverride("1.1.1.1"); err != nil || got != "1.1.1.1:53" {
		t.Fatalf("unexpected normalized override %q, %v", got, err)
	}
	if _, err := ValidateDNSOverride("dns.google"); err == nil {
		t.Fatal("accepted a hostname that could recurse through system DNS")
	}
	if got, err := ValidateDNSOverride(""); err != nil || got != "" {
		t.Fatalf("empty override must keep automatic DNS: %q, %v", got, err)
	}
}

func TestScanDNSRejectsInvalidListBeforeNetworkIO(t *testing.T) {
	if _, err := ScanDNS("dns.google"); err == nil {
		t.Fatal("accepted a hostname in a DNS IP scan")
	}
	if _, err := ScanDNS(""); err == nil {
		t.Fatal("accepted an empty DNS scan")
	}
}

func TestDNSDraftAndSettingsRespectOperationGate(t *testing.T) {
	StopProxy()
	before := currentDNSOverride()
	proxyStartMu.Lock()
	defer proxyStartMu.Unlock()
	if got, err := ValidateDNSOverride("9.9.9.9"); err != nil || got != "9.9.9.9:53" {
		t.Fatalf("draft validation depends on active operations: %q %v", got, err)
	}
	if err := configureForTest("both", "9.9.9.9", "", 10808, 10809); err == nil {
		t.Fatal("DNS changed while startup owns settings")
	}
	if currentDNSOverride() != before {
		t.Fatal("rejected settings mutated DNS")
	}
}
