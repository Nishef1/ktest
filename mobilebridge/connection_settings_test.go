package mobilebridge

import "testing"

func TestConfigureConnectionRejectsPartialUpdate(t *testing.T) {
	StopProxy()
	oldFamily, oldDNS, oldTLS := currentDestinationFamily(), currentDNSOverride(), currentAetherTLS()
	defer func() {
		destinationFamilyMu.Lock()
		destinationFamily = oldFamily
		destinationFamilyMu.Unlock()
		dnsOverrideMu.Lock()
		dnsOverride = oldDNS
		dnsOverrideMu.Unlock()
		aetherTLSMu.Lock()
		aetherTLSOpts = oldTLS
		aetherTLSMu.Unlock()
	}()
	if err := ConfigureConnection("ipv4", "9.9.9.9", "auto", "auto", "auto", "", false, 10808, 10808); err == nil {
		t.Fatal("invalid ports accepted")
	}
	if currentDestinationFamily() != oldFamily || currentDNSOverride() != oldDNS || currentAetherTLS().Key() != oldTLS.Key() {
		t.Fatal("rejected configuration mutated existing settings")
	}
}

func TestConfigureConnectionRefusesOfflineWork(t *testing.T) {
	StopProxy()
	release, err := beginManualIdentityWork()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := ConfigureConnection("both", "", "auto", "auto", "auto", "", false, 10808, 10809); err == nil {
		t.Fatal("settings accepted during identity operation")
	}
}
