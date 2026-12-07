package mobilebridge

import (
	"testing"
)

func TestSetDNSOverrideValidatesAndCanReset(t *testing.T) {
	if err := SetDNSOverride("1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	if got := currentDNSOverride(); got != "1.1.1.1:53" {
		t.Fatalf("unexpected normalized override %q", got)
	}
	if err := SetDNSOverride("dns.google"); err == nil {
		t.Fatal("accepted a hostname that could recurse through system DNS")
	}
	if got := currentDNSOverride(); got != "1.1.1.1:53" {
		t.Fatalf("invalid update changed active override: %q", got)
	}
	if err := SetDNSOverride(""); err != nil {
		t.Fatal(err)
	}
	if got := currentDNSOverride(); got != "" {
		t.Fatalf("empty override did not restore automatic DNS: %q", got)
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

func TestDNSDraftAndSetterRespectOperationGate(t *testing.T) {
	StopProxy()
	before := currentDNSOverride()
	proxyStartMu.Lock()
	defer proxyStartMu.Unlock()
	if got, err := ValidateDNSOverride("9.9.9.9"); err != nil || got != "9.9.9.9:53" {
		t.Fatalf("draft validation depends on active operations: %q %v", got, err)
	}
	if err := SetDNSOverride("9.9.9.9"); err == nil {
		t.Fatal("DNS changed while startup owns settings")
	}
	if currentDNSOverride() != before {
		t.Fatal("rejected setter mutated DNS")
	}
}
