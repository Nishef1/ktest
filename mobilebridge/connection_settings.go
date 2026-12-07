package mobilebridge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

// ConfigureConnection validates the whole next-session snapshot before
// publishing any field, using the existing offline admission lock. A rejected
// value cannot leave a half-applied combination of DNS, TLS and listener ports.
func ConfigureConnection(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int) error {
	if family == "" || !smartproxy.ValidDestinationFamily(family) {
		return errors.New("invalid destination family")
	}
	dns = strings.TrimSpace(dns)
	if dns != "" {
		normalized, err := connectiondns.NormalizeServer(dns)
		if err != nil {
			return fmt.Errorf("invalid DNS: %w", err)
		}
		dns = normalized
	}
	tlsOptions, err := tlsshape.ParseOptions(fingerprint, sni, fragment)
	if err != nil {
		return fmt.Errorf("invalid TLS settings: %w", err)
	}
	region, err = aether.NormalizeRegion(region)
	if err != nil {
		return fmt.Errorf("invalid Psiphon region: %w", err)
	}
	if err := validListenerPorts(socks, http); err != nil {
		return err
	}
	if !proxyStartMu.TryLock() {
		return errors.New("finish startup before applying connection settings")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() || cdnScanRunning() {
		return errors.New("finish active connection or offline operations before applying settings")
	}
	destinationFamilyMu.Lock()
	dnsOverrideMu.Lock()
	aetherTLSMu.Lock()
	nativeSettingsMu.Lock()
	listenerPortMu.Lock()
	destinationFamily = family
	dnsOverride = dns
	aetherTLSOpts = tlsOptions
	psiphonRegion = region
	viaAetherFirst = viaAether
	listenerSOCKS, listenerHTTP = socks, http
	listenerPortMu.Unlock()
	nativeSettingsMu.Unlock()
	aetherTLSMu.Unlock()
	dnsOverrideMu.Unlock()
	destinationFamilyMu.Unlock()
	return nil
}
